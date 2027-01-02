import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' as c;
import 'package:wbh_protocol/wbh_protocol.dart';

String tokenHash(String token) => c.sha256.convert(utf8.encode(token)).toString();

class DeviceRec {
  final String id;
  final String pairId;
  final String role; // 'a' | 'b'
  final String tokenHash;
  int lastSeen;
  bool offlineAlerted;

  /// How many minutes *the partner* may stay silent before this device is alerted.
  int offlineMinutes;

  DeviceRec({
    required this.id,
    required this.pairId,
    required this.role,
    required this.tokenHash,
    required this.lastSeen,
    this.offlineAlerted = false,
    this.offlineMinutes = 30,
  });

  Map<String, dynamic> toJson() => {
        'id': id,
        'pair': pairId,
        'role': role,
        'th': tokenHash,
        'seen': lastSeen,
        'alerted': offlineAlerted,
        'offMin': offlineMinutes,
      };

  factory DeviceRec.fromJson(Map<String, dynamic> j) => DeviceRec(
        id: j['id'] as String,
        pairId: j['pair'] as String,
        role: j['role'] as String,
        tokenHash: j['th'] as String,
        lastSeen: j['seen'] as int,
        offlineAlerted: j['alerted'] as bool? ?? false,
        offlineMinutes: j['offMin'] as int? ?? 30,
      );
}

class PairRec {
  final String id;
  final int createdAt;
  String? joinProof;
  String? sealedKey;
  final List<String> devices;

  PairRec({
    required this.id,
    required this.createdAt,
    this.joinProof,
    this.sealedKey,
    List<String>? devices,
  }) : devices = devices ?? [];

  bool get complete => devices.length == 2;

  Map<String, dynamic> toJson() => {
        'id': id,
        'created': createdAt,
        'jp': joinProof,
        'sk': sealedKey,
        'devices': devices,
      };

  factory PairRec.fromJson(Map<String, dynamic> j) => PairRec(
        id: j['id'] as String,
        createdAt: j['created'] as int,
        joinProof: j['jp'] as String?,
        sealedKey: j['sk'] as String?,
        devices: (j['devices'] as List).cast<String>().toList(),
      );
}

/// File-backed store. Metadata in `state.json`, envelopes in daily JSONL files.
/// Everything is also kept in memory — two people produce little data.
class Store {
  final Directory dir;
  late String createKey;
  int seq = 0;
  final Map<String, PairRec> pairs = {};
  final Map<String, DeviceRec> devices = {};
  final Map<String, String> _byTokenHash = {};
  final Set<String> _unpaired = {};
  final List<Envelope> envelopes = [];

  bool _dirty = false;
  Future<void> _ioChain = Future.value();

  Store._(this.dir);

  Directory get _envDir => Directory('${dir.path}/env');
  File get _stateFile => File('${dir.path}/state.json');

  static Future<Store> open(Directory dir, {String? createKeyOverride}) async {
    final s = Store._(dir);
    await s._envDir.create(recursive: true);
    final envKey = (createKeyOverride ?? Platform.environment['CREATE_KEY'] ?? '').trim();
    if (await s._stateFile.exists()) {
      final j = jsonDecode(await s._stateFile.readAsString()) as Map<String, dynamic>;
      s.createKey = envKey.isNotEmpty ? envKey : (j['createKey'] as String);
      s.seq = j['seq'] as int? ?? 0;
      for (final u in (j['unpaired'] as List? ?? const [])) {
        s._unpaired.add(u as String);
      }
      for (final p in (j['pairs'] as List? ?? const [])) {
        final r = PairRec.fromJson(p as Map<String, dynamic>);
        s.pairs[r.id] = r;
      }
      for (final d in (j['devices'] as List? ?? const [])) {
        final r = DeviceRec.fromJson(d as Map<String, dynamic>);
        s.devices[r.id] = r;
        s._byTokenHash[r.tokenHash] = r.id;
      }
    } else {
      s.createKey = envKey.isNotEmpty ? envKey : randomId(18);
      await s.saveState();
    }
    final files = await s._envDir
        .list()
        .where((e) => e is File && e.path.endsWith('.jsonl'))
        .cast<File>()
        .toList();
    files.sort((a, b) => a.path.compareTo(b.path));
    for (final f in files) {
      for (final line in await f.readAsLines()) {
        if (line.trim().isEmpty) continue;
        try {
          final e = Envelope.fromJson(jsonDecode(line) as Map<String, dynamic>);
          s.envelopes.add(e);
          if (e.seq > s.seq) s.seq = e.seq;
        } catch (_) {
          // skip corrupt line (e.g. power loss mid-write)
        }
      }
    }
    s.envelopes.sort((a, b) => a.seq.compareTo(b.seq));
    return s;
  }

  // ---- state --------------------------------------------------------------

  void markDirty() => _dirty = true;

  Future<void> flushIfDirty() async {
    if (_dirty) await saveState();
  }

  Future<void> saveState() => _serial(() async {
        _dirty = false;
        final j = {
          'createKey': createKey,
          'seq': seq,
          'unpaired': _unpaired.toList(),
          'pairs': pairs.values.map((p) => p.toJson()).toList(),
          'devices': devices.values.map((d) => d.toJson()).toList(),
        };
        final tmp = File('${_stateFile.path}.tmp');
        await tmp.writeAsString(const JsonEncoder.withIndent(' ').convert(j), flush: true);
        await tmp.rename(_stateFile.path);
      });

  String _signToken(String pairId, String role) {
    final hmac = c.Hmac(c.sha256, utf8.encode(createKey));
    final digest = hmac.convert(utf8.encode('wbh-st1:$pairId:$role'));
    return b64uEncode(digest.bytes);
  }

  DeviceRec? deviceByToken(String token) {
    final id = _byTokenHash[tokenHash(token)];
    if (id != null) return devices[id];

    // Self-healing stateless token recovery for ephemeral free-tier containers:
    // if `CREATE_KEY` is pinned via env, previously paired phones restore
    // their routing records automatically after a container redeploy/restart.
    if (!token.startsWith('st1.')) return null;
    final parts = token.split('.');
    if (parts.length != 4) return null;
    final pairId = parts[1];
    final role = parts[2];
    final sig = parts[3];
    if (pairId.isEmpty || (role != 'a' && role != 'b') || _unpaired.contains(pairId)) {
      return null;
    }
    if (!constantTimeEquals(sig, _signToken(pairId, role))) return null;

    final pair = pairs.putIfAbsent(
      pairId,
      () => PairRec(id: pairId, createdAt: nowMs()),
    );
    for (final r in const ['a', 'b']) {
      final devId = '${pairId}_$r';
      if (!devices.containsKey(devId)) {
        final tok = 'st1.$pairId.$r.${_signToken(pairId, r)}';
        final rec = DeviceRec(
          id: devId,
          pairId: pairId,
          role: r,
          tokenHash: tokenHash(tok),
          lastSeen: nowMs(),
        );
        devices[devId] = rec;
        _byTokenHash[rec.tokenHash] = devId;
      }
      if (!pair.devices.contains(devId)) pair.devices.add(devId);
    }
    markDirty();
    return devices['${pairId}_$role'];
  }

  DeviceRec? partnerOf(DeviceRec d) {
    final p = pairs[d.pairId];
    if (p == null) return null;
    for (final id in p.devices) {
      if (id != d.id) return devices[id];
    }
    return null;
  }

  /// Returns (device, plaintext token).
  (DeviceRec, String) addDevice(PairRec pair, String role) {
    final devId = '${pair.id}_$role';
    final token = 'st1.${pair.id}.$role.${_signToken(pair.id, role)}';
    final dev = DeviceRec(
      id: devId,
      pairId: pair.id,
      role: role,
      tokenHash: tokenHash(token),
      lastSeen: nowMs(),
    );
    devices[dev.id] = dev;
    _byTokenHash[dev.tokenHash] = dev.id;
    if (!pair.devices.contains(dev.id)) pair.devices.add(dev.id);
    return (dev, token);
  }

  Future<void> deletePair(String pairId) async {
    _unpaired.add(pairId);
    final p = pairs.remove(pairId);
    if (p == null) return;
    for (final id in p.devices) {
      final d = devices.remove(id);
      if (d != null) _byTokenHash.remove(d.tokenHash);
    }
    await deleteWhere((e) => e.pairId == pairId);
    await saveState();
  }

  /// Purges half-created QR pairing invites that were never scanned within [maxAgeMs].
  int expireIncompletePairs(int cutoffMs) {
    final expiredIds = pairs.values
        .where((p) => !p.complete && p.createdAt < cutoffMs)
        .map((p) => p.id)
        .toList();
    for (final id in expiredIds) {
      final p = pairs.remove(id);
      if (p == null) continue;
      for (final devId in p.devices) {
        final d = devices.remove(devId);
        if (d != null) _byTokenHash.remove(d.tokenHash);
      }
      markDirty();
    }
    return expiredIds.length;
  }

  // ---- envelopes ----------------------------------------------------------

  Future<Envelope> append({
    required String pairId,
    required String from,
    required String to,
    required String kind,
    required String blob,
  }) async {
    final e = Envelope(
      seq: ++seq,
      pairId: pairId,
      from: from,
      to: to,
      kind: kind,
      ts: nowMs(),
      blob: blob,
    );
    envelopes.add(e);
    markDirty();
    await _serial(() => _fileFor(e.ts)
        .writeAsString('${jsonEncode(e.toJson())}\n', mode: FileMode.append, flush: true));
    return e;
  }

  Iterable<Envelope> backlog(String to, int since) =>
      envelopes.where((e) => e.to == to && e.seq > since);

  /// Removes matching envelopes and rewrites affected day files.
  Future<int> deleteWhere(bool Function(Envelope) test) async {
    final removed = envelopes.where(test).toList();
    if (removed.isEmpty) return 0;
    envelopes.removeWhere(test);
    final days = removed.map((e) => _dayKey(e.ts)).toSet();
    await _serial(() async {
      for (final day in days) {
        await _rewriteDay(day);
      }
    });
    return removed.length;
  }

  Future<int> purgeOlderThan(int cutoffMs) async {
    final n = await deleteWhere((e) => e.ts < cutoffMs);
    // Drop any stale empty files.
    final cutoffDay = _dayKey(cutoffMs);
    await _serial(() async {
      await for (final f in _envDir.list()) {
        if (f is! File) continue;
        final name = f.uri.pathSegments.last.replaceAll('.jsonl', '');
        if (name.compareTo(cutoffDay) < 0) await f.delete();
      }
    });
    return n;
  }

  Future<void> _rewriteDay(String day) async {
    final f = File('${_envDir.path}/$day.jsonl');
    final keep = envelopes.where((e) => _dayKey(e.ts) == day).toList();
    if (keep.isEmpty) {
      if (await f.exists()) await f.delete();
      return;
    }
    final tmp = File('${f.path}.tmp');
    await tmp.writeAsString(keep.map((e) => '${jsonEncode(e.toJson())}\n').join(), flush: true);
    await tmp.rename(f.path);
  }

  File _fileFor(int ts) => File('${_envDir.path}/${_dayKey(ts)}.jsonl');

  static String _dayKey(int ts) {
    final d = DateTime.fromMillisecondsSinceEpoch(ts, isUtc: true);
    return '${d.year.toString().padLeft(4, '0')}-'
        '${d.month.toString().padLeft(2, '0')}-${d.day.toString().padLeft(2, '0')}';
  }

  /// Serialises file IO so appends/rewrites never interleave.
  Future<T> _serial<T>(Future<T> Function() op) {
    final next = _ioChain.then((_) => op());
    _ioChain = next.then((_) {}, onError: (_) {});
    return next;
  }
}

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:wbh_protocol/wbh_protocol.dart';

import 'store.dart';

void _log(String m) => stdout.writeln('${DateTime.now().toIso8601String()} $m');

class _Client {
  final WebSocket ws;
  final DeviceRec dev;
  int lastFrameAt;
  bool supportsProbe = false;
  Timer? probeTimer;

  _Client(this.ws, this.dev) : lastFrameAt = nowMs();

  void clearProbe() {
    probeTimer?.cancel();
    probeTimer = null;
  }

  void send(Map<String, dynamic> frame) {
    if (ws.readyState != WebSocket.open) return;
    try {
      ws.add(jsonEncode(frame));
    } catch (_) {
      // socket closing concurrently; the close handler cleans up
    }
  }
}

/// HTTP pairing API + WebSocket relay + offline watchdog.
class Relay {
  final Store store;
  final int retentionDays;
  final Duration watchdogInterval;
  final Duration staleClientTimeout;
  final Duration probeTimeout;
  final Duration onDemandProbeTimeout;
  final Map<String, _Client> _clients = {};
  final Map<String, List<int>> _pairRateBuckets = {};
  final List<Timer> _timers = [];

  Relay(
    this.store, {
    this.retentionDays = 30,
    this.watchdogInterval = const Duration(seconds: 30),
    // Screen-off mobile standby friendly defaults: tolerate 5G DRX / Wi-Fi DTIM
    // sleep without false eviction while neither user is actively looking,
    // paired with fast 8s on-demand probing whenever the partner opens the app
    // (`watch: true`) or sends a message/command!
    this.staleClientTimeout = const Duration(seconds: 50),
    this.probeTimeout = const Duration(seconds: 15),
    this.onDemandProbeTimeout = const Duration(seconds: 8),
  });

  void start() {
    _timers.add(Timer.periodic(watchdogInterval, (_) => runWatchdog()));
    _timers.add(Timer.periodic(const Duration(seconds: 5), (_) => sweepStaleClients()));
    _timers.add(Timer.periodic(const Duration(minutes: 1), (_) => store.flushIfDirty()));
    _timers.add(Timer.periodic(const Duration(hours: 1), (_) => _purge()));
    _purge();
  }

  Future<void> stop() async {
    for (final t in _timers) {
      t.cancel();
    }
    for (final c in _clients.values.toList()) {
      c.clearProbe();
      await c.ws.close();
    }
    await store.saveState();
  }

  bool isOnline(String deviceId) => _clients.containsKey(deviceId);

  // ---- HTTP ---------------------------------------------------------------

  Future<void> handle(HttpRequest req) async {
    final path = req.uri.path;
    try {
      if (path == '/v1/ws') return await _upgrade(req);
      if (path == '/' || path == '/healthz' || path == '/v1/health') {
        return _json(req, 200, {'service': 'WayBackHome Relay', 'ok': true, 'time': nowMs()});
      }
      if (req.method == 'POST' && path == '/v1/pair/create') return await _create(req);
      if (req.method == 'POST' && path == '/v1/pair/join') return await _join(req);
      if (req.method == 'GET' && path == '/v1/pair/status') return _status(req);
      return _json(req, 404, {'error': 'not found'});
    } catch (e) {
      _log('error on $path: $e');
      return _json(req, 400, {'error': 'bad request'});
    }
  }

  Future<void> _create(HttpRequest req) async {
    if (!_allowPairAttempt(req)) {
      return _json(req, 429, {'error': 'too many pairing attempts, try later'});
    }
    final body = await _body(req);
    final createKey = body['createKey'];
    final proof = body['joinProof'];
    if (createKey is! String || !constantTimeEquals(createKey, store.createKey)) {
      return _json(req, 403, {'error': 'invalid setup code'});
    }
    if (proof is! String || proof.length < 32 || proof.length > 128) {
      return _json(req, 400, {'error': 'invalid joinProof'});
    }
    final pair = PairRec(id: randomId(12), createdAt: nowMs(), joinProof: proof);
    store.pairs[pair.id] = pair;
    final (dev, token) = store.addDevice(pair, 'a');
    await store.saveState();
    _log('pair ${pair.id} created');
    _json(req, 200, {'pairId': pair.id, 'deviceId': dev.id, 'token': token});
  }

  Future<void> _join(HttpRequest req) async {
    if (!_allowPairAttempt(req)) {
      return _json(req, 429, {'error': 'too many pairing attempts, try later'});
    }
    final body = await _body(req);
    final pairId = body['pairId'];
    final proof = body['joinProof'];
    final sealedKey = body['sealedKey'];
    if (pairId is! String || proof is! String || sealedKey is! String || sealedKey.length > 4096) {
      return _json(req, 400, {'error': 'invalid join payload'});
    }
    final pair = store.pairs[pairId];
    if (pair == null ||
        pair.complete ||
        pair.joinProof == null ||
        nowMs() - pair.createdAt > 30 * 60000 ||
        !constantTimeEquals(proof, pair.joinProof!)) {
      return _json(req, 403, {'error': 'invite invalid or already used'});
    }
    pair.joinProof = null;
    pair.sealedKey = sealedKey;
    final (dev, token) = store.addDevice(pair, 'b');
    await store.saveState();
    _log('pair ${pair.id} joined');
    final inviter = store.partnerOf(dev);
    if (inviter != null) {
      _clients[inviter.id]?.send({
        'op': Op.presence,
        ...Presence(online: true, lastSeen: dev.lastSeen).toJson(),
      });
    }
    _json(req, 200, {'deviceId': dev.id, 'token': token});
  }

  bool _allowPairAttempt(HttpRequest req) {
    final xff = req.headers.value('x-forwarded-for');
    final ip = (xff != null && xff.isNotEmpty)
        ? xff.split(',').first.trim()
        : (req.connectionInfo?.remoteAddress.address ?? 'unknown');
    final now = nowMs();
    final bucket = _pairRateBuckets.putIfAbsent(ip, () => <int>[]);
    bucket.removeWhere((t) => now - t > 60000);
    if (bucket.length >= 20) return false;
    bucket.add(now);
    if (_pairRateBuckets.length > 1024) {
      _pairRateBuckets.removeWhere((_, v) {
        v.removeWhere((t) => now - t > 60000);
        return v.isEmpty;
      });
    }
    return true;
  }

  void _status(HttpRequest req) {
    final dev = _auth(req);
    if (dev == null) return _json(req, 401, {'error': 'unauthorized'});
    final pair = store.pairs[dev.pairId];
    if (pair == null) return _json(req, 404, {'error': 'pair expired'});
    _json(req, 200, {
      'complete': pair.complete,
      if (dev.role == 'a') 'sealedKey': pair.sealedKey,
    });
  }

  DeviceRec? _auth(HttpRequest req) {
    final h = req.headers.value(HttpHeaders.authorizationHeader) ?? '';
    if (!h.startsWith('Bearer ')) return null;
    return store.deviceByToken(h.substring(7).trim());
  }

  static Future<Map<String, dynamic>> _body(HttpRequest req) async {
    final text = await utf8.decoder.bind(req).join();
    if (text.length > 64 * 1024) throw const FormatException('too large');
    return jsonDecode(text) as Map<String, dynamic>;
  }

  static void _json(HttpRequest req, int status, Map<String, dynamic> body) {
    req.response
      ..statusCode = status
      ..headers.contentType = ContentType.json
      ..headers.set('X-Content-Type-Options', 'nosniff')
      ..headers.set('Cache-Control', 'no-store')
      ..write(jsonEncode(body));
    req.response.close();
  }

  // ---- WebSocket ----------------------------------------------------------

  Future<void> _upgrade(HttpRequest req) async {
    final dev = _auth(req);
    if (dev == null) return _json(req, 401, {'error': 'unauthorized'});
    if (!WebSocketTransformer.isUpgradeRequest(req)) {
      return _json(req, 400, {'error': 'websocket expected'});
    }
    final ws = await WebSocketTransformer.upgrade(req);
    // 45s transport ping prevents reverse-proxy NAT idle drops without waking
    // screen-locked mobile radios 12 times/min or killing 10s DRX transitions!
    ws.pingInterval = const Duration(seconds: 45);

    final old = _clients[dev.id];
    final client = _Client(ws, dev);
    _clients[dev.id] = client;
    if (old != null) {
      old.clearProbe();
      await old.ws.close(4000, 'replaced');
    }

    _touch(dev);
    _notifyPartnerPresence(dev, online: true);

    ws.listen(
      (data) => _onFrame(client, data),
      onDone: () => _onClose(client),
      onError: (_) => _onClose(client),
      cancelOnError: true,
    );
  }

  void _onClose(_Client c) {
    c.clearProbe();
    if (_clients[c.dev.id] != c) return; // replaced by a newer connection
    _clients.remove(c.dev.id);
    _notifyPartnerPresence(c.dev, online: false);
  }

  /// Actively probes [c] and evicts it if no frame returns within [timeout]
  /// (defaults to [probeTimeout]). An inbound TCP data frame (`probe`) wakes
  /// a sleeping screen-off mobile modem via hardware IRQ if radios are on,
  /// while catching genuinely disconnected radios within [timeout].
  void _armLivenessProbe(_Client c, {Duration? timeout}) {
    if (c.probeTimer != null || _clients[c.dev.id] != c) return;
    final armedAt = nowMs();
    final wait = timeout ?? probeTimeout;
    c.send({'op': 'probe', 'serverTime': armedAt});
    c.probeTimer = Timer(wait, () {
      c.probeTimer = null;
      if (_clients[c.dev.id] != c) return;
      if (c.lastFrameAt >= armedAt) return;
      _log('device ${c.dev.id} failed liveness probe -> offline');
      _clients.remove(c.dev.id);
      _notifyPartnerPresence(c.dev, online: false);
      unawaited(c.ws.close(4002, 'heartbeat timeout').catchError((_) {}));
    });
  }

  /// Periodic sweep for idle half-open connections.
  void sweepStaleClients() {
    final now = nowMs();
    final cutoff = staleClientTimeout.inMilliseconds;
    for (final c in _clients.values.toList()) {
      if (now - c.lastFrameAt >= cutoff) {
        _armLivenessProbe(c);
      }
    }
  }

  Future<void> _onFrame(_Client c, dynamic data) async {
    if (data is! String || data.length > 256 * 1024) return;
    c.lastFrameAt = nowMs();
    c.clearProbe();
    Map<String, dynamic> f;
    try {
      final decoded = jsonDecode(data);
      if (decoded is! Map<String, dynamic>) return;
      f = decoded;
    } catch (_) {
      return;
    }
    try {
      final dev = c.dev;
      if (!store.devices.containsKey(dev.id)) {
        await c.ws.close(4001, 'unpaired');
        return;
      }
      _touch(dev);
      final partner = store.partnerOf(dev);

      switch (f['op']) {
        case 'bye':
          _log('device ${dev.id} sent bye/shutdown -> offline');
          c.clearProbe();
          if (_clients[dev.id] == c) {
            _clients.remove(dev.id);
            _notifyPartnerPresence(dev, online: false);
          }
          await c.ws.close(1000, 'bye');

        case Op.ping:
          c.supportsProbe = true;
          if (f['watch'] == true && partner != null) {
            final pc = _clients[partner.id];
            if (pc != null && nowMs() - pc.lastFrameAt > 5000) {
              _armLivenessProbe(pc, timeout: onDemandProbeTimeout);
            }
          }
          c.send({
            'op': Op.pong,
            'serverTime': nowMs(),
            if (partner != null) 'partner': _presenceOf(partner)!.toJson(),
          });

        case Op.hello:
          if (f['probe'] == true) c.supportsProbe = true;
          if (partner != null) {
            final pc = _clients[partner.id];
            if (pc != null && nowMs() - pc.lastFrameAt > 5000) {
              _armLivenessProbe(pc, timeout: onDemandProbeTimeout);
            }
          }
          final rawSince = f['since'] is int ? f['since'] as int : 0;
          final since = (rawSince < 0 || rawSince > store.seq) ? 0 : rawSince;
          c.send({
            'op': Op.welcome,
            'deviceId': dev.id,
            'role': dev.role,
            'paired': partner != null,
            'partner': _presenceOf(partner)?.toJson(),
            'offlineMinutes': dev.offlineMinutes,
            'serverTime': nowMs(),
          });
          var cursor = since;
          for (final e in store.backlog(dev.id, since)) {
            c.send(e.toFrame());
            cursor = e.seq;
          }
          c.send({'op': Op.synced, 'cursor': cursor});

        case Op.send:
          final kind = f['kind'] is String ? f['kind'] as String : null;
          final blob = f['blob'] is String ? f['blob'] as String : null;
          if (partner == null ||
              kind == null ||
              blob == null ||
              blob.isEmpty ||
              !Kind.all.contains(kind)) {
            c.send({'op': Op.error, 'cid': f['cid'], 'msg': 'cannot send'});
            return;
          }
          final e = await store.append(
              pairId: dev.pairId, from: dev.id, to: partner.id, kind: kind, blob: blob);
          final partnerClient = _clients[partner.id];
          if (partnerClient != null) {
            partnerClient.send(e.toFrame());
            // Verify partner socket is genuinely alive when actively sending a message/command.
            if (nowMs() - partnerClient.lastFrameAt > 3000) {
              _armLivenessProbe(partnerClient, timeout: onDemandProbeTimeout);
            }
          }
          c.send({'op': Op.ack, 'cid': f['cid'], 'seq': e.seq, 'ts': e.ts});

        case Op.settings:
          final m = f['offlineMinutes'];
          if (m is int && m >= 5 && m <= 24 * 60) {
            dev.offlineMinutes = m;
            await store.saveState();
          }
          c.send({'op': Op.ack, 'cid': f['cid']});

        case Op.deleteMine:
          final kind = f['kind'] is String ? f['kind'] as String : null;
          final from = f['from'] is int ? f['from'] as int : 0;
          final to = f['to'] is int ? f['to'] as int : nowMs();
          final n = await store.deleteWhere((e) =>
              e.from == dev.id && (kind == null || e.kind == kind) && e.ts >= from && e.ts <= to);
          _log('device ${dev.id} deleted $n envelopes');
          c.send({'op': Op.ack, 'cid': f['cid'], 'deleted': n});

        case Op.unpair:
          _log('pair ${dev.pairId} unpaired');
          final partnerClient = partner == null ? null : _clients[partner.id];
          await store.deletePair(dev.pairId);
          c.send({'op': Op.ack, 'cid': f['cid']});
          await c.ws.close(4001, 'unpaired');
          await partnerClient?.ws.close(4001, 'unpaired');
      }
    } catch (e) {
      _log('ws frame error on ${c.dev.id}: $e');
    }
  }

  // ---- presence & watchdog ------------------------------------------------

  Presence? _presenceOf(DeviceRec? d) => d == null
      ? null
      : Presence(online: isOnline(d.id), lastSeen: d.lastSeen, offlineAlerted: d.offlineAlerted);

  void _notifyPartnerPresence(DeviceRec dev, {required bool online}) {
    final partner = store.partnerOf(dev);
    if (partner == null) return;
    _clients[partner.id]?.send({'op': Op.presence, ..._presenceOf(dev)!.toJson()});
  }

  void _touch(DeviceRec dev) {
    dev.lastSeen = nowMs();
    store.markDirty();
    if (dev.offlineAlerted) {
      dev.offlineAlerted = false;
      final partner = store.partnerOf(dev);
      if (partner != null) {
        _clients[partner.id]?.send(
            {'op': Op.alert, 'type': AlertType.partnerOnline, 'lastSeen': dev.lastSeen});
      }
      _log('device ${dev.id} back online');
    }
  }

  /// Public for tests; normally driven by a timer.
  void runWatchdog() {
    final now = nowMs();
    for (final dev in store.devices.values) {
      if (dev.offlineAlerted) continue;
      final watcher = store.partnerOf(dev);
      if (watcher == null) continue;
      if (now - dev.lastSeen < watcher.offlineMinutes * 60000) continue;
      dev.offlineAlerted = true;
      store.markDirty();
      _log('device ${dev.id} silent for ${(now - dev.lastSeen) ~/ 60000} min -> alert');
      // If the watcher is offline it will learn this from `welcome.partner.offlineAlerted`.
      _clients[watcher.id]?.send(
          {'op': Op.alert, 'type': AlertType.partnerOffline, 'lastSeen': dev.lastSeen});
    }
  }

  Future<void> _purge() async {
    final now = nowMs();
    final cutoff = now - retentionDays * Duration.millisecondsPerDay;
    final n = await store.purgeOlderThan(cutoff);
    if (n > 0) _log('purged $n envelopes older than $retentionDays days');
    final exp = store.expireIncompletePairs(now - 30 * 60000);
    if (exp > 0) _log('expired $exp incomplete pair invites');
    _pairRateBuckets.removeWhere((_, v) {
      v.removeWhere((t) => now - t > 60000);
      return v.isEmpty;
    });
  }
}

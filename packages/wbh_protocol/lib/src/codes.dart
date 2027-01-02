import 'dart:convert';

import 'util.dart';

/// Information needed to reach a relay server.
class ServerInfo {
  /// host:port, e.g. `203.0.113.7:443`.
  final String host;

  /// SHA-256 fingerprint (hex) of the server's TLS certificate (DER).
  /// Empty string means plain (non-TLS) connection — only for local testing.
  final String certFp;

  const ServerInfo({required this.host, required this.certFp});

  static final RegExp _validHostRe =
      RegExp(r'^[a-zA-Z0-9.\-\[\]:]{1,253}$');

  static bool isValidHost(String h) =>
      _validHostRe.hasMatch(h) && !h.contains('..') && !h.startsWith('-');

  bool get tls => certFp.isNotEmpty;
  String get httpBase => '${tls ? 'https' : 'http'}://$host';
  String get wsUrl => '${tls ? 'wss' : 'ws'}://$host/v1/ws';

  Map<String, dynamic> toJson() => {'h': host, 'fp': certFp};
  factory ServerInfo.fromJson(Map<String, dynamic> j) =>
      ServerInfo(host: j['h'] as String, certFp: (j['fp'] as String?) ?? '');
}

/// Printed by the server at start-up; scanned by the first phone.
class SetupCode {
  static const prefix = 'WBH1S:';
  final ServerInfo server;

  /// Secret required to create a new pair on this server.
  final String createKey;

  const SetupCode({required this.server, required this.createKey});

  String encode() => prefix +
      b64uEncode(utf8.encode(jsonEncode({...server.toJson(), 'k': createKey})));

  static SetupCode? tryParse(String raw) {
    final s = raw.trim();
    if (!s.startsWith(prefix) || s.length > 2048) return null;
    try {
      final j = jsonDecode(utf8.decode(b64uDecode(s.substring(prefix.length))))
          as Map<String, dynamic>;
      final srv = ServerInfo.fromJson(j);
      final k = j['k'] as String;
      if (!ServerInfo.isValidHost(srv.host) || k.isEmpty || k.length > 256) {
        return null;
      }
      return SetupCode(server: srv, createKey: k);
    } catch (_) {
      return null;
    }
  }
}

/// Shown as QR on the first phone; scanned by the second phone.
class InviteCode {
  static const prefix = 'WBH1P:';
  final ServerInfo server;
  final String pairId;

  /// 32 random bytes, never sent to the server.
  final List<int> joinSecret;

  /// X25519 public key of the inviting phone.
  final List<int> inviterPub;

  const InviteCode({
    required this.server,
    required this.pairId,
    required this.joinSecret,
    required this.inviterPub,
  });

  String encode() => prefix +
      b64uEncode(utf8.encode(jsonEncode({
        ...server.toJson(),
        'p': pairId,
        's': b64uEncode(joinSecret),
        'k': b64uEncode(inviterPub),
      })));

  static InviteCode? tryParse(String raw) {
    final s = raw.trim();
    if (!s.startsWith(prefix) || s.length > 2048) return null;
    try {
      final j = jsonDecode(utf8.decode(b64uDecode(s.substring(prefix.length))))
          as Map<String, dynamic>;
      final srv = ServerInfo.fromJson(j);
      final pairId = j['p'] as String;
      final joinSecret = b64uDecode(j['s'] as String);
      final inviterPub = b64uDecode(j['k'] as String);
      if (!ServerInfo.isValidHost(srv.host) ||
          pairId.isEmpty ||
          pairId.length > 64 ||
          joinSecret.length != 32 ||
          inviterPub.length != 32 ||
          inviterPub.every((b) => b == 0)) {
        return null;
      }
      return InviteCode(
        server: srv,
        pairId: pairId,
        joinSecret: joinSecret,
        inviterPub: inviterPub,
      );
    } catch (_) {
      return null;
    }
  }
}

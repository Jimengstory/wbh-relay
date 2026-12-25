/// WebSocket frames (JSON objects with an `op` field).
///
/// Client -> server
///   hello        {since}                 after connecting; server replays backlog
///   send         {cid, kind, blob}       store + forward an encrypted envelope
///   ping         {}                      keep-alive; also refreshes "last seen"
///   settings     {offlineMinutes}        how long partner may be silent before alert
///   delete_mine  {kind, from, to}        delete own stored envelopes (server ts range)
///   unpair       {}                      delete pair and all its data
///
/// Server -> client
///   welcome      {deviceId, role, paired, partner: Presence, serverTime}
///   env          Envelope
///   synced       {cursor}                backlog replay finished
///   ack          {cid, seq, ts}
///   presence     Presence                partner connected / disconnected
///   alert        {type: partner_offline|partner_online, lastSeen}
///   pong / error {msg}
class Op {
  static const hello = 'hello';
  static const send = 'send';
  static const ping = 'ping';
  static const settings = 'settings';
  static const deleteMine = 'delete_mine';
  static const unpair = 'unpair';

  static const welcome = 'welcome';
  static const env = 'env';
  static const synced = 'synced';
  static const ack = 'ack';
  static const presence = 'presence';
  static const alert = 'alert';
  static const pong = 'pong';
  static const error = 'error';
}

/// Envelope kinds visible to the server (contents are encrypted).
class Kind {
  static const loc = 'loc';
  static const msg = 'msg';
  static const evt = 'evt';
  static const all = {loc, msg, evt};
}

class AlertType {
  static const partnerOffline = 'partner_offline';
  static const partnerOnline = 'partner_online';
}

class Envelope {
  final int seq;
  final String pairId;
  final String from;
  final String to;
  final String kind;

  /// Server receive time (ms since epoch).
  final int ts;
  final String blob;

  const Envelope({
    required this.seq,
    required this.pairId,
    required this.from,
    required this.to,
    required this.kind,
    required this.ts,
    required this.blob,
  });

  Map<String, dynamic> toJson() => {
        'seq': seq,
        'pair': pairId,
        'from': from,
        'to': to,
        'kind': kind,
        'ts': ts,
        'blob': blob,
      };

  factory Envelope.fromJson(Map<String, dynamic> j) => Envelope(
        seq: j['seq'] as int,
        pairId: j['pair'] as String,
        from: j['from'] as String,
        to: j['to'] as String,
        kind: j['kind'] as String,
        ts: j['ts'] as int,
        blob: j['blob'] as String,
      );

  /// Frame sent to the recipient (pairId/to omitted).
  Map<String, dynamic> toFrame() =>
      {'op': Op.env, 'seq': seq, 'from': from, 'kind': kind, 'ts': ts, 'blob': blob};
}

class Presence {
  final bool online;
  final int? lastSeen;
  final bool offlineAlerted;

  const Presence({required this.online, this.lastSeen, this.offlineAlerted = false});

  Map<String, dynamic> toJson() =>
      {'online': online, 'lastSeen': lastSeen, 'offlineAlerted': offlineAlerted};

  factory Presence.fromJson(Map<String, dynamic> j) => Presence(
        online: j['online'] as bool? ?? false,
        lastSeen: j['lastSeen'] as int?,
        offlineAlerted: j['offlineAlerted'] as bool? ?? false,
      );
}

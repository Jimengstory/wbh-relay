/// Decrypted payloads exchanged end-to-end between the two phones.

/// Location report. Coordinates are always WGS-84 (raw GPS).
class LocationPayload {
  final double lat;
  final double lng;
  final double? acc;
  final double? spd;
  final double? alt;
  final int? bat;
  final bool? chg;

  /// 'wifi' | 'mobile' | 'none' | 'other'
  final String? net;

  /// 'normal' | 'live' | 'sos' | 'lowpower' | 'locate'
  final String mode;

  /// Device time of the fix (ms since epoch).
  final int at;

  const LocationPayload({
    required this.lat,
    required this.lng,
    this.acc,
    this.spd,
    this.alt,
    this.bat,
    this.chg,
    this.net,
    this.mode = 'normal',
    required this.at,
  });

  Map<String, dynamic> toJson() => {
        'lat': lat,
        'lng': lng,
        if (acc != null) 'acc': acc,
        if (spd != null) 'spd': spd,
        if (alt != null) 'alt': alt,
        if (bat != null) 'bat': bat,
        if (chg != null) 'chg': chg,
        if (net != null) 'net': net,
        'mode': mode,
        'at': at,
      };

  factory LocationPayload.fromJson(Map<String, dynamic> j) => LocationPayload(
        lat: (j['lat'] as num).toDouble(),
        lng: (j['lng'] as num).toDouble(),
        acc: (j['acc'] as num?)?.toDouble(),
        spd: (j['spd'] as num?)?.toDouble(),
        alt: (j['alt'] as num?)?.toDouble(),
        bat: j['bat'] as int?,
        chg: j['chg'] as bool?,
        net: j['net'] as String?,
        mode: j['mode'] as String? ?? 'normal',
        at: j['at'] as int,
      );
}

/// Text message.
class ChatPayload {
  final String id;
  final String text;
  final int at;

  const ChatPayload({required this.id, required this.text, required this.at});

  Map<String, dynamic> toJson() => {'id': id, 'text': text, 'at': at};

  factory ChatPayload.fromJson(Map<String, dynamic> j) =>
      ChatPayload(id: j['id'] as String, text: j['text'] as String, at: j['at'] as int);
}

/// Event types carried in [EventPayload].
class Evt {
  /// data: {active: bool}
  static const sos = 'sos';

  /// data: {level: int}
  static const lowBattery = 'low_battery';

  /// data: {bat: int?} — best effort, sent on ACTION_SHUTDOWN
  static const shutdown = 'shutdown';

  /// Remote command to partner. data: {name: Cmd.*, until: ms?}
  static const cmd = 'cmd';

  /// data: {id: String?, upTo: ms} — my phone received and stored your message(s)
  static const delivered = 'delivered';

  /// data: {upTo: ms} — I have read your messages up to this time
  static const read = 'read';

  /// data: {from: ms, to: ms} — I deleted my track in this range (device time)
  static const trackDeleted = 'track_deleted';

  /// data: {issues: [String]} — my background permissions are broken
  static const health = 'health';

  /// data: {name: Cmd.*, ok: bool} — acknowledgement of a command
  static const cmdAck = 'cmd_ack';
}

class Cmd {
  /// Report location immediately.
  static const locate = 'locate';

  /// Report every few seconds until `until`.
  static const live = 'live';

  /// Play loud alarm (lost phone).
  static const ring = 'ring';

  /// Stop ringing.
  static const stopRing = 'stop_ring';
}

class EventPayload {
  final String type;
  final int at;
  final Map<String, dynamic> data;

  const EventPayload({required this.type, required this.at, this.data = const {}});

  Map<String, dynamic> toJson() => {'type': type, 'at': at, 'data': data};

  factory EventPayload.fromJson(Map<String, dynamic> j) => EventPayload(
        type: j['type'] as String,
        at: j['at'] as int,
        data: (j['data'] as Map?)?.cast<String, dynamic>() ?? const {},
      );
}

import 'dart:async';
import 'dart:io';

import 'package:wbh_protocol/wbh_protocol.dart';
import 'package:wbh_server/src/relay.dart';
import 'package:wbh_server/src/setup.dart';
import 'package:wbh_server/src/store.dart';

/// Environment variables:
///   PORT            listen port (default: 8080 when TLS=proxy, else 443)
///   DATA_DIR        data directory (default ./data)
///   PUBLIC_HOST     public IP or domain shown in the setup code
///   CREATE_KEY      optional fixed pairing secret (enables stateless container restarts)
///   RETENTION_DAYS  days to keep envelopes (default 30)
///   TLS             "on" (self-signed pinned TLS), "proxy" (behind platform HTTPS/WSS CA proxy),
///                   or "off" (local plain-text testing only)
///
/// Flags:
///   --print-setup   print the setup QR code and exit
Future<void> main(List<String> args) async {
  final env = Platform.environment;
  final rawTls = (env['TLS'] ?? '').trim().toLowerCase();
  final autoProxyHost =
      env['SPACE_HOST'] ?? env['RENDER_EXTERNAL_HOSTNAME'] ?? '';
  final tlsMode = rawTls.isNotEmpty
      ? rawTls
      : (autoProxyHost.isNotEmpty ? 'proxy' : 'on');

  final defaultPort = tlsMode == 'proxy' ? 8080 : 443;
  final port = int.tryParse(env['PORT'] ?? '') ?? defaultPort;
  final dataDir = Directory(env['DATA_DIR'] ?? 'data');
  final retention = int.tryParse(env['RETENTION_DAYS'] ?? '') ?? 30;
  await dataDir.create(recursive: true);

  final store = await Store.open(dataDir);
  final tls = tlsMode == 'on' ? await loadOrCreateTls(dataDir) : null;

  var publicHost = (env['PUBLIC_HOST'] ?? autoProxyHost).trim();
  publicHost = publicHost
      .replaceFirst(RegExp(r'^https?://', caseSensitive: false), '')
      .replaceAll(RegExp(r'/+$'), '');

  String advertisedHost;
  String certFp;
  if (tlsMode == 'proxy') {
    advertisedHost =
        publicHost.isNotEmpty ? publicHost : '你的容器域名.b4a.run';
    certFp = 'ca';
  } else {
    if (publicHost.isEmpty) publicHost = await guessPublicIp();
    advertisedHost = publicHost.contains(':') ? publicHost : '$publicHost:$port';
    certFp = tls?.fingerprint ?? '';
  }

  final setup = SetupCode(
    server: ServerInfo(host: advertisedHost, certFp: certFp),
    createKey: store.createKey,
  );
  await File('${dataDir.path}/setup.txt').writeAsString('${setup.encode()}\n');

  if (args.contains('--print-setup')) {
    printSetup(setup);
    return;
  }

  final relay = Relay(store, retentionDays: retention)..start();
  final server = tls == null
      ? await HttpServer.bind(InternetAddress.anyIPv4, port)
      : await HttpServer.bindSecure(InternetAddress.anyIPv4, port, tls.context);
  server.idleTimeout = const Duration(seconds: 120);
  server.listen(relay.handle);

  stdout.writeln(
    'WayBackHome relay listening on :$port (tlsMode: $tlsMode, host: $advertisedHost, retention: $retention days)',
  );
  printSetup(setup);

  Future<void> shutdown(ProcessSignal s) async {
    stdout.writeln('Shutting down ($s)...');
    await relay.stop();
    await server.close(force: true);
    exit(0);
  }

  ProcessSignal.sigint.watch().listen(shutdown);
  if (!Platform.isWindows) ProcessSignal.sigterm.watch().listen(shutdown);
}

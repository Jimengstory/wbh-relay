import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' as c;
import 'package:qr/qr.dart';
import 'package:wbh_protocol/wbh_protocol.dart';

class TlsMaterial {
  final SecurityContext context;
  final String fingerprint;
  TlsMaterial(this.context, this.fingerprint);
}

/// Loads (or creates with openssl) a self-signed certificate.
/// Phones pin its SHA-256 fingerprint, so no domain / public CA is needed.
Future<TlsMaterial> loadOrCreateTls(Directory dataDir) async {
  final cert = File('${dataDir.path}/cert.pem');
  final key = File('${dataDir.path}/key.pem');
  if (!await cert.exists() || !await key.exists()) {
    stdout.writeln('Generating self-signed TLS certificate...');
    final openssl = _findOpenssl();
    final r = await Process.run(openssl, [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
      '-nodes', '-days', '36500', '-subj', '/CN=waybackhome',
      '-keyout', key.path, '-out', cert.path,
    ]);
    if (r.exitCode != 0) {
      throw StateError('openssl failed: ${r.stderr}\n'
          'Install openssl or provide cert.pem/key.pem in ${dataDir.path}');
    }
  }
  final ctx = SecurityContext()
    ..useCertificateChain(cert.path)
    ..usePrivateKey(key.path);
  return TlsMaterial(ctx, certFingerprint(await cert.readAsString()));
}

String certFingerprint(String pem) {
  final m = RegExp(r'-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----')
      .firstMatch(pem);
  if (m == null) throw const FormatException('no certificate in PEM');
  final der = base64.decode(m.group(1)!.replaceAll(RegExp(r'\s'), ''));
  return c.sha256.convert(der).toString();
}

String _findOpenssl() {
  if (Platform.isWindows) {
    const git = r'C:\Program Files\Git\usr\bin\openssl.exe';
    if (File(git).existsSync()) return git;
  }
  return 'openssl';
}

/// Best effort public address discovery when PUBLIC_HOST is not configured.
Future<String> guessPublicIp() async {
  try {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 4);
    final req = await client.getUrl(Uri.parse('https://api.ipify.org'));
    final res = await req.close().timeout(const Duration(seconds: 5));
    final ip = (await utf8.decoder.bind(res).join()).trim();
    client.close();
    if (RegExp(r'^[\d.]+$').hasMatch(ip)) return ip;
  } catch (_) {}
  for (final ni in await NetworkInterface.list(type: InternetAddressType.IPv4)) {
    for (final a in ni.addresses) {
      if (!a.isLoopback) return a.address;
    }
  }
  return '127.0.0.1';
}

void printSetup(SetupCode code) {
  final text = code.encode();
  stdout.writeln('');
  stdout.writeln('================ WayBackHome 服务器配置码 ================');
  stdout.writeln('在第一台手机上选择「创建配对」并扫描下方二维码（或粘贴配置码）。');
  stdout.writeln('服务器地址: ${code.server.host}');
  stdout.writeln('证书指纹:   ${code.server.certFp}');
  stdout.writeln('');
  stdout.write(renderQr(text));
  stdout.writeln('');
  stdout.writeln('配置码（可复制）:');
  stdout.writeln(text);
  stdout.writeln('==========================================================');
  stdout.writeln('');
}

/// Renders a QR code with Unicode half blocks (light modules drawn as blocks,
/// so it scans on dark terminal backgrounds).
String renderQr(String data) {
  final qr = QrCode.fromData(data: data, errorCorrectLevel: QrErrorCorrectLevel.L);
  final img = QrImage(qr);
  final n = qr.moduleCount;
  const quiet = 2;
  bool light(int x, int y) {
    if (x < 0 || y < 0 || x >= n || y >= n) return true;
    return !img.isDark(y, x);
  }

  final sb = StringBuffer();
  for (var y = -quiet; y < n + quiet; y += 2) {
    for (var x = -quiet; x < n + quiet; x++) {
      final top = light(x, y);
      final bottom = light(x, y + 1);
      sb.write(top && bottom
          ? '█'
          : top
              ? '▀'
              : bottom
                  ? '▄'
                  : ' ');
    }
    sb.writeln();
  }
  return sb.toString();
}

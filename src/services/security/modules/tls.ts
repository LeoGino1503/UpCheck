import { finding, fetchHome, result } from "../helpers.js";
import type { ScanModuleResult } from "../types.js";
import tls from "tls";

export async function scanSslTls(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const parsed = new URL(baseUrl);

  if (parsed.protocol !== "https:") {
    findings.push(
      finding("ssl_tls", "critical", "Không HTTPS", "Site dùng HTTP — dữ liệu không mã hóa.", {
        remediation: "Bật TLS và redirect HTTP → HTTPS.",
      })
    );
    return result("ssl_tls", start, findings, false);
  }

  findings.push(
    finding("ssl_tls", "info", "HTTPS enabled", `Host: ${parsed.hostname}`)
  );

  await new Promise<void>((resolve) => {
    const socket = tls.connect(
      { host: parsed.hostname, port: 443, servername: parsed.hostname, rejectUnauthorized: false },
      () => {
        const cert = socket.getPeerCertificate();
        if (cert?.valid_to) {
          const exp = new Date(cert.valid_to);
          const days = (exp.getTime() - Date.now()) / 86400000;
          if (days < 0)
            findings.push(
              finding("ssl_tls", "critical", "Certificate expired", `Hết hạn: ${cert.valid_to}`)
            );
          else if (days < 30)
            findings.push(
              finding("ssl_tls", "high", "Certificate sắp hết hạn", `Còn ${Math.floor(days)} ngày.`, {
                evidence: { valid_to: cert.valid_to },
              })
            );
          if (cert.issuer?.CN === cert.subject?.CN)
            findings.push(
              finding("ssl_tls", "high", "Self-signed certificate", "Issuer trùng subject.", {
                remediation: "Dùng Let's Encrypt hoặc CA tin cậy.",
              })
            );
        }
        const proto = socket.getProtocol?.();
        if (proto && (proto.includes("TLSv1") && !proto.includes("1.3") && !proto.includes("1.2")))
          findings.push(
            finding("ssl_tls", "high", "TLS version yếu", `Protocol: ${proto}`, {
              remediation: "Chỉ bật TLS 1.2+.",
            })
          );
        socket.end();
        resolve();
      }
    );
    socket.on("error", () => {
      findings.push(
        finding("ssl_tls", "medium", "Không kiểm tra được cert", "TLS handshake probe thất bại.")
      );
      resolve();
    });
    setTimeout(() => {
      socket.destroy();
      resolve();
    }, 5000);
  });

  return result("ssl_tls", start, findings);
}

package org.astarteplatform.devicesdk.crypto;

import java.io.StringWriter;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.net.ssl.SSLSocket;
import javax.xml.bind.DatatypeConverter;

public class AstarteSslUtils {
  private static final List<String> ALLOWED_TLS_PROTOCOLS = Arrays.asList("TLSv1.3", "TLSv1.2");

  /**
   * Enables TLSv1.3 and TLSv1.2 on the given socket if supported, falling back to TLSv1.2 by
   * default if neither is reported in {@link SSLSocket#getSupportedProtocols()}.
   */
  public static void enableTlsProtocols(SSLSocket socket) {
    Set<String> supported = new HashSet<>(Arrays.asList(socket.getSupportedProtocols()));
    List<String> enabled = new ArrayList<>();
    for (String protocol : ALLOWED_TLS_PROTOCOLS) {
      if (supported.contains(protocol)) {
        enabled.add(protocol);
      }
    }
    if (enabled.isEmpty()) {
      socket.setEnabledProtocols(new String[] {"TLSv1.2"});
    } else {
      socket.setEnabledProtocols(enabled.toArray(new String[0]));
    }
  }

  public static String certificateToPEM(Certificate cert) {
    StringWriter sw = new StringWriter();
    try {
      sw.write("-----BEGIN CERTIFICATE-----\n");
      sw.write(
          DatatypeConverter.printBase64Binary(cert.getEncoded()).replaceAll("(.{64})", "$1\n"));
      sw.write("\n-----END CERTIFICATE-----\n");
    } catch (CertificateEncodingException e) {
      e.printStackTrace();
    }
    return sw.toString();
  }
}

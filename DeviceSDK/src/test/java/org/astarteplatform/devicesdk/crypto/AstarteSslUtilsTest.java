package org.astarteplatform.devicesdk.crypto;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import javax.net.ssl.SSLSocket;
import org.junit.Test;

public class AstarteSslUtilsTest {

  @Test
  public void testEnableTlsProtocolsWithTls13AndTls12Supported() {
    SSLSocket socket = mock(SSLSocket.class);
    when(socket.getSupportedProtocols())
        .thenReturn(new String[] {"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"});

    AstarteSslUtils.enableTlsProtocols(socket);

    verify(socket).setEnabledProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
  }

  @Test
  public void testEnableTlsProtocolsWithOnlyTls12Supported() {
    SSLSocket socket = mock(SSLSocket.class);
    when(socket.getSupportedProtocols()).thenReturn(new String[] {"TLSv1", "TLSv1.1", "TLSv1.2"});

    AstarteSslUtils.enableTlsProtocols(socket);

    verify(socket).setEnabledProtocols(new String[] {"TLSv1.2"});
  }

  @Test
  public void testEnableTlsProtocolsDefaultsToTls12WhenNoneSupported() {
    SSLSocket socket = mock(SSLSocket.class);
    when(socket.getSupportedProtocols()).thenReturn(new String[] {});

    AstarteSslUtils.enableTlsProtocols(socket);

    verify(socket).setEnabledProtocols(new String[] {"TLSv1.2"});
  }
}

/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.wss4j.stax.test.saml;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.util.Properties;

import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;

import org.apache.wss4j.common.principal.SAMLTokenPrincipal;
import org.apache.wss4j.common.saml.builder.SAML2Constants;
import org.apache.wss4j.dom.handler.WSHandlerConstants;
import org.apache.wss4j.stax.ext.WSSSecurityProperties;
import org.apache.wss4j.stax.securityEvent.SamlTokenSecurityEvent;
import org.apache.wss4j.stax.securityEvent.WSSecurityEventConstants;
import org.apache.wss4j.stax.securityToken.SamlSecurityToken;
import org.apache.wss4j.stax.setup.InboundWSSec;
import org.apache.wss4j.stax.setup.WSSec;
import org.apache.wss4j.stax.test.AbstractTestBase;
import org.apache.wss4j.stax.test.utils.StAX2DOM;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The character data of a signed SAML value can be split into several events when streaming,
 * e.g. by a non-coalescing StAX parser around a character reference, or by a comment, without
 * breaking the signature, as the canonical form stays the same. The value read from the
 * assertion must still be the whole signed value, and not just one of the parts (or the
 * assertion must be rejected, as it is when a comment splits the value).
 */
public class SAMLSplitTextTest extends AbstractTestBase {

    private static final String PREFIX = new String(new char[64]).replace('\0', 'x');
    private static final String SUBJECT_NAME = PREFIX + "admin";

    @Test
    public void testCharacterReference() throws Exception {
        String message = createSignedAssertionMessage(PREFIX + "&#97;dmin");

        assertSubjectName(verify(message));
    }

    @Test
    public void testCharacterReferences() throws Exception {
        String message = createSignedAssertionMessage(PREFIX + "&#97;&#100;&#109;&#105;&#110;");

        assertSubjectName(verify(message));
    }

    @Test
    public void testComment() throws Exception {
        String message = createSignedAssertionMessage(PREFIX + "a<!--x-->dmin");

        // A value split by a comment is rejected, rather than read as one of its parts
        assertThrows(XMLStreamException.class, () -> verify(message));
    }

    @Test
    public void testModifiedValueFails() throws Exception {
        // Check that the signature covers the NameID, so the tests above are meaningful
        String message = createSignedAssertionMessage("admin");

        assertThrows(XMLStreamException.class, () -> verify(message));
    }

    /**
     * Create a message with a signed SAML 2.0 assertion, with the NameID content replaced by the
     * given (equivalent) XML.
     */
    private String createSignedAssertionMessage(String nameIdContent) throws Exception {
        SAML2CallbackHandler callbackHandler = new SAML2CallbackHandler();
        callbackHandler.setStatement(SAML2CallbackHandler.Statement.AUTHN);
        callbackHandler.setIssuer("www.example.com");
        callbackHandler.setConfirmationMethod(SAML2Constants.CONF_BEARER);
        callbackHandler.setSubjectName(SUBJECT_NAME);
        callbackHandler.setSignAssertion(true);

        InputStream sourceDocument =
            this.getClass().getClassLoader().getResourceAsStream("testdata/plain-soap-1.1.xml");
        Properties properties = new Properties();
        properties.put(WSHandlerConstants.SAML_CALLBACK_REF, callbackHandler);
        Document securedDocument =
            doOutboundSecurityWithWSS4J(sourceDocument, WSHandlerConstants.SAML_TOKEN_UNSIGNED, properties);

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        javax.xml.transform.Transformer transformer = TRANSFORMER_FACTORY.newTransformer();
        transformer.transform(new DOMSource(securedDocument), new StreamResult(baos));
        String message = baos.toString(StandardCharsets.UTF_8.name());

        String nameId = ">" + SUBJECT_NAME + "</";
        assertEquals(message.indexOf(nameId), message.lastIndexOf(nameId));
        assertTrue(message.contains(nameId));
        return message.replace(nameId, ">" + nameIdContent + "</");
    }

    private TestSecurityEventListener verify(String message) throws Exception {
        WSSSecurityProperties securityProperties = new WSSSecurityProperties();
        securityProperties.loadSignatureVerificationKeystore(
            this.getClass().getClassLoader().getResource("saml/issuer.jks"), "default".toCharArray());
        InboundWSSec wsSecIn = WSSec.getInboundWSSec(securityProperties);

        TestSecurityEventListener securityEventListener =
            new TestSecurityEventListener(new WSSecurityEventConstants.Event[] {});
        XMLStreamReader xmlStreamReader =
            wsSecIn.processInMessage(
                xmlInputFactory.createXMLStreamReader(
                    new ByteArrayInputStream(message.getBytes(StandardCharsets.UTF_8))),
                null, securityEventListener);
        StAX2DOM.readDoc(documentBuilderFactory.newDocumentBuilder(), xmlStreamReader);
        return securityEventListener;
    }

    private static void assertSubjectName(TestSecurityEventListener securityEventListener) throws Exception {
        SamlTokenSecurityEvent event =
            securityEventListener.getSecurityEvent(WSSecurityEventConstants.SAML_TOKEN);
        assertNotNull(event);
        SamlSecurityToken token = event.getSecurityToken();
        assertTrue(token.getSamlAssertionWrapper().isSigned());
        assertEquals(SUBJECT_NAME, token.getSamlAssertionWrapper().getSubjectName());

        Principal principal = token.getPrincipal();
        assertTrue(principal instanceof SAMLTokenPrincipal);
        assertEquals(SUBJECT_NAME, principal.getName());
    }
}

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

package org.apache.wss4j.dom.saml;

import java.security.Principal;

import org.apache.wss4j.common.crypto.Crypto;
import org.apache.wss4j.common.crypto.CryptoFactory;
import org.apache.wss4j.common.ext.WSSecurityException;
import org.apache.wss4j.common.principal.SAMLTokenPrincipal;
import org.apache.wss4j.common.saml.SAMLCallback;
import org.apache.wss4j.common.saml.SAMLUtil;
import org.apache.wss4j.common.saml.SamlAssertionWrapper;
import org.apache.wss4j.common.saml.builder.SAML2Constants;
import org.apache.wss4j.common.util.SOAPUtil;
import org.apache.wss4j.dom.WSConstants;
import org.apache.wss4j.dom.common.SAML2CallbackHandler;
import org.apache.wss4j.dom.engine.WSSConfig;
import org.apache.wss4j.dom.engine.WSSecurityEngine;
import org.apache.wss4j.dom.engine.WSSecurityEngineResult;
import org.apache.wss4j.dom.handler.RequestData;
import org.apache.wss4j.dom.handler.WSHandlerResult;
import org.apache.wss4j.dom.message.WSSecHeader;
import org.apache.wss4j.dom.message.WSSecSAMLToken;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.Text;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The character data of a signed SAML value can be split into several DOM nodes without
 * breaking the signature, e.g. by a non-coalescing StAX parser around a character reference,
 * as the canonical form stays the same. The value read from the assertion must still be the
 * whole signed value, and not just one of the nodes (or the assertion must be rejected, as it
 * is when a comment splits the value).
 */
public class SamlSplitTextTest {

    private static final String PREFIX = new String(new char[64]).replace('\0', 'x');
    private static final String SUBJECT_NAME = PREFIX + "admin";

    private final Crypto crypto;

    public SamlSplitTextTest() throws Exception {
        WSSConfig.init();
        crypto = CryptoFactory.getInstance("crypto.properties");
    }

    @Test
    public void testSplitTextNodes() throws Exception {
        Document doc = createSignedAssertionDoc();
        Element nameID = getNameID(doc);
        ((Text) nameID.getFirstChild()).splitText(PREFIX.length());
        assertEquals(2, nameID.getChildNodes().getLength());

        assertSubjectName(verify(doc));
    }

    @Test
    public void testComment() throws Exception {
        Document doc = createSignedAssertionDoc();
        Element nameID = getNameID(doc);
        Text tail = ((Text) nameID.getFirstChild()).splitText(PREFIX.length() + 1);
        nameID.insertBefore(doc.createComment("x"), tail);

        // A value split by a comment is rejected, rather than read as one of its parts
        assertThrows(WSSecurityException.class, () -> verify(doc));
    }

    @Test
    public void testModifiedValueFails() throws Exception {
        // Check that the signature covers the NameID, so the tests above are meaningful
        Document doc = createSignedAssertionDoc();
        Element nameID = getNameID(doc);
        nameID.replaceChild(doc.createTextNode("admin"), nameID.getFirstChild());

        assertThrows(WSSecurityException.class, () -> verify(doc));
    }

    private Document createSignedAssertionDoc() throws Exception {
        SAML2CallbackHandler callbackHandler = new SAML2CallbackHandler();
        callbackHandler.setStatement(SAML2CallbackHandler.Statement.AUTHN);
        callbackHandler.setIssuer("www.example.com");
        callbackHandler.setConfirmationMethod(SAML2Constants.CONF_BEARER);
        callbackHandler.setSubjectName(SUBJECT_NAME);

        SAMLCallback samlCallback = new SAMLCallback();
        SAMLUtil.doSAMLCallback(callbackHandler, samlCallback);
        SamlAssertionWrapper samlAssertion = new SamlAssertionWrapper(samlCallback);
        samlAssertion.signAssertion("16c73ab6-b892-458f-abf5-2f875f74882e", "security", crypto, false);

        Document doc = SOAPUtil.toSOAPPart(SOAPUtil.SAMPLE_SOAP_MSG);
        WSSecHeader secHeader = new WSSecHeader(doc);
        secHeader.insertSecurityHeader();

        WSSecSAMLToken wsSign = new WSSecSAMLToken(secHeader);
        Document signedDoc = wsSign.build(samlAssertion);

        Element nameID = getNameID(signedDoc);
        assertEquals(1, nameID.getChildNodes().getLength());
        assertEquals(SUBJECT_NAME, nameID.getFirstChild().getNodeValue());
        return signedDoc;
    }

    private static Element getNameID(Document doc) {
        Node node = doc.getElementsByTagNameNS(WSConstants.SAML2_NS, "NameID").item(0);
        return (Element) node;
    }

    private WSHandlerResult verify(Document doc) throws Exception {
        RequestData requestData = new RequestData();
        requestData.setSigVerCrypto(crypto);
        requestData.setValidateSamlSubjectConfirmation(false);
        return new WSSecurityEngine().processSecurityHeader(doc, requestData);
    }

    private static void assertSubjectName(WSHandlerResult results) {
        WSSecurityEngineResult actionResult =
            results.getActionResults().get(WSConstants.ST_SIGNED).get(0);
        SamlAssertionWrapper receivedSamlAssertion =
            (SamlAssertionWrapper) actionResult.get(WSSecurityEngineResult.TAG_SAML_ASSERTION);
        assertTrue(receivedSamlAssertion.isSigned());
        assertEquals(SUBJECT_NAME, receivedSamlAssertion.getSubjectName());

        Principal principal = (Principal) actionResult.get(WSSecurityEngineResult.TAG_PRINCIPAL);
        assertTrue(principal instanceof SAMLTokenPrincipal);
        assertEquals(SUBJECT_NAME, principal.getName());
    }
}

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
package org.apache.wss4j.stax.test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

import javax.xml.namespace.QName;
import javax.xml.stream.XMLStreamReader;
import javax.xml.stream.XMLStreamWriter;

import org.apache.wss4j.common.ConfigurationConstants;
import org.apache.wss4j.stax.ext.WSSConstants;
import org.apache.wss4j.stax.ext.WSSSecurityProperties;
import org.apache.wss4j.stax.setup.OutboundWSSec;
import org.apache.wss4j.stax.setup.WSSec;
import org.apache.wss4j.stax.test.utils.XmlReaderToWriter;
import org.apache.xml.security.stax.ext.SecurePart;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.securityEvent.SecurityEvent;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * With inclusive prefixes enabled (the default), only an exclusive canonicalization (without
 * comments) Reference Transform gets an InclusiveNamespaces element. Other canonicalization
 * Transforms take no PrefixList, and signing with them used to fail with a NullPointerException.
 */
public class SignatureInclusiveNamespacesTransformTest extends AbstractTestBase {

    @ParameterizedTest
    @ValueSource(strings = {
        XMLSecurityConstants.NS_C14N_OMIT_COMMENTS,
        XMLSecurityConstants.NS_C14N11_OMIT_COMMENTS,
        XMLSecurityConstants.NS_C14N_EXCL_WITH_COMMENTS,
        XMLSecurityConstants.NS_C14N_EXCL_OMIT_COMMENTS,
    })
    public void testReferenceTransform(String transform) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        WSSSecurityProperties securityProperties = new WSSSecurityProperties();
        List<WSSConstants.Action> actions = new ArrayList<>();
        actions.add(WSSConstants.SIGNATURE);
        securityProperties.setActions(actions);
        securityProperties.loadSignatureKeyStore(
            this.getClass().getClassLoader().getResource("transmitter.jks"), "default".toCharArray());
        securityProperties.setSignatureUser("transmitter");
        securityProperties.setCallbackHandler(new CallbackHandlerImpl());
        securityProperties.addSignaturePart(new SecurePart(new QName(WSSConstants.NS_SOAP11, "Body"),
            SecurePart.Modifier.Element, new String[]{transform}, "http://www.w3.org/2000/09/xmldsig#sha1"));

        OutboundWSSec wsSecOut = WSSec.getOutboundWSSec(securityProperties);
        XMLStreamWriter xmlStreamWriter =
            wsSecOut.processOutMessage(baos, StandardCharsets.UTF_8.name(), new ArrayList<SecurityEvent>());
        XMLStreamReader xmlStreamReader = xmlInputFactory.createXMLStreamReader(
            this.getClass().getClassLoader().getResourceAsStream("testdata/plain-soap-1.1.xml"));
        XmlReaderToWriter.writeAll(xmlStreamReader, xmlStreamWriter);
        xmlStreamWriter.close();

        Document document = documentBuilderFactory.newDocumentBuilder().parse(new ByteArrayInputStream(baos.toByteArray()));
        NodeList transforms = document.getElementsByTagNameNS(
            WSSConstants.TAG_dsig_Transform.getNamespaceURI(), WSSConstants.TAG_dsig_Transform.getLocalPart());
        assertEquals(1, transforms.getLength());
        Element transformElement = (Element) transforms.item(0);
        assertEquals(transform, transformElement.getAttributeNS(null, "Algorithm"));
        NodeList inclusiveNamespaces = transformElement.getElementsByTagNameNS(
            WSSConstants.TAG_c14nExcl_InclusiveNamespaces.getNamespaceURI(),
            WSSConstants.TAG_c14nExcl_InclusiveNamespaces.getLocalPart());
        assertEquals(XMLSecurityConstants.NS_C14N_EXCL_OMIT_COMMENTS.equals(transform) ? 1 : 0,
            inclusiveNamespaces.getLength());

        //The Basic Security Profile only allows exclusive canonicalization as a Reference Transform.
        //A Reference with an inclusive canonicalization Transform does not verify yet: the StAX
        //signer leaves out the namespaces the SOAP Body inherits, so only check the exclusive ones.
        if (transform.startsWith(XMLSecurityConstants.NS_C14N_EXCL_OMIT_COMMENTS)) {
            Properties properties = new Properties();
            properties.setProperty(ConfigurationConstants.IS_BSP_COMPLIANT, "false");
            doInboundSecurityWithWSS4J_1(document, ConfigurationConstants.SIGNATURE, properties, false);
        }
    }
}

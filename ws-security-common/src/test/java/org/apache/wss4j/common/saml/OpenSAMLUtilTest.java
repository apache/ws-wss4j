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

package org.apache.wss4j.common.saml;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.ServiceLoader;

import javax.xml.namespace.QName;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.validation.Schema;

import net.shibboleth.shared.xml.ParserPool;
import net.shibboleth.shared.xml.impl.BasicParserPool;
import org.apache.wss4j.common.ext.WSSecurityException;
import org.apache.xml.security.c14n.Canonicalizer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.opensaml.core.config.ConfigurationService;
import org.opensaml.core.config.Initializer;
import org.opensaml.core.config.provider.MapBasedConfiguration;
import org.opensaml.core.xml.config.XMLObjectProviderRegistry;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.xmlsec.config.DecryptionParserPool;
import org.opensaml.xmlsec.signature.X509Certificate;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.Text;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Some tests for OpenSAMLUtil
 */
public class OpenSAMLUtilTest {

    @BeforeEach
    public void resetOpenSAML() throws Exception {
        // Start each test with neither OpenSAML nor WSS4J initialized
        ConfigurationService.setConfiguration(new MapBasedConfiguration());
        Field initialized = OpenSAMLUtil.class.getDeclaredField("samlEngineInitialized");
        initialized.setAccessible(true);
        initialized.setBoolean(null, false);
    }

    @Test
    public void testInitSamlEngine() throws Exception {
        OpenSAMLUtil.initSamlEngine();

        // https://issues.apache.org/jira/browse/WSS-678 OpenSAML Decrypter initialization failed
        new org.opensaml.saml.saml2.encryption.Decrypter(null, null, null);

        // The decryption parser pool is distinct from the general parser pool
        DecryptionParserPool decryptionParserPool = ConfigurationService.get(DecryptionParserPool.class);
        assertNotNull(decryptionParserPool);
        assertNotSame(OpenSAMLUtil.getParserPool(), decryptionParserPool.getParserPool());
        assertRejectsDoctype(decryptionParserPool.getParserPool());

        assertWss4jConfig();
    }

    // https://issues.apache.org/jira/browse/WSS-697
    @Test
    public void testExistingOpenSAMLConfigurationIsPreserved() throws Exception {
        // Initialize OpenSAML in the same way as InitializationService.initialize(), except for the
        // metrics initializer, as metrics-core is excluded from the WSS4J dependencies
        for (Initializer initializer : ServiceLoader.load(Initializer.class)) {
            if (!initializer.getClass().getName().endsWith(".MetricRegistryInitializer")) {
                initializer.init();
            }
        }

        ParserPool parserPool = XMLObjectProviderRegistrySupport.getParserPool();
        DecryptionParserPool decryptionParserPool = ConfigurationService.get(DecryptionParserPool.class);
        assertNotNull(parserPool);
        assertNotNull(decryptionParserPool);

        OpenSAMLUtil.initSamlEngine();

        assertSame(parserPool, XMLObjectProviderRegistrySupport.getParserPool());
        assertSame(parserPool, OpenSAMLUtil.getParserPool());
        assertSame(decryptionParserPool, ConfigurationService.get(DecryptionParserPool.class));

        new org.opensaml.saml.saml2.encryption.Decrypter(null, null, null);

        assertWss4jConfig();
    }

    // e.g. in OSGi, InitializationService may only find some of the initializers
    @Test
    public void testPartialOpenSAMLConfiguration() throws Exception {
        XMLObjectProviderRegistry registry = new XMLObjectProviderRegistry();
        ConfigurationService.register(XMLObjectProviderRegistry.class, registry);
        BasicParserPool parserPool = new BasicParserPool();
        parserPool.initialize();
        registry.setParserPool(parserPool);

        OpenSAMLUtil.initSamlEngine();

        assertSame(registry, ConfigurationService.get(XMLObjectProviderRegistry.class));
        assertSame(parserPool, OpenSAMLUtil.getParserPool());
        assertNotNull(XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilder(Assertion.DEFAULT_ELEMENT_NAME));
        assertNotNull(ConfigurationService.get(DecryptionParserPool.class));
        assertWss4jConfig();
    }

    @Test
    public void testDecryptionParserPoolFallback() throws Exception {
        String factoryProperty = DocumentBuilderFactory.class.getName();
        String oldFactory = System.getProperty(factoryProperty);
        System.setProperty(factoryProperty, NoDeferNodeExpansionDocumentBuilderFactory.class.getName());
        try {
            OpenSAMLUtil.initSamlEngine();
        } finally {
            if (oldFactory == null) {
                System.clearProperty(factoryProperty);
            } else {
                System.setProperty(factoryProperty, oldFactory);
            }
        }

        // The XML parser does not support the decryption-specific feature, so the default parser pool is used
        DecryptionParserPool decryptionParserPool = ConfigurationService.get(DecryptionParserPool.class);
        assertNotNull(decryptionParserPool);
        assertSame(OpenSAMLUtil.getParserPool(), decryptionParserPool.getParserPool());
        assertRejectsDoctype(decryptionParserPool.getParserPool());

        new org.opensaml.saml.saml2.encryption.Decrypter(null, null, null);
    }

    // A value read from a DOM must be the whole value, however its character data is split
    // into nodes, as the XML signature over it only covers the canonical form

    private static final String SAML2_NS = "urn:oasis:names:tc:SAML:2.0:assertion";
    private static final String PREFIX = "x".repeat(64);
    private static final String NAME = PREFIX + "admin";

    @Test
    public void testFromDomSplitTextNodes() throws Exception {
        Document doc = parseAssertion(NAME, NAME);
        // e.g. as a non-coalescing StAX parser creates them around a character reference
        ((Text) getElement(doc, "NameID").getFirstChild()).splitText(PREFIX.length());
        ((Text) getElement(doc, "AttributeValue").getFirstChild()).splitText(PREFIX.length());

        assertValuesAfterFromDom(doc, NAME, NAME);
    }

    @Test
    public void testFromDomManySplitTextNodes() throws Exception {
        Document doc = parseAssertion(NAME, NAME);
        Text text = (Text) getElement(doc, "NameID").getFirstChild();
        for (int i = 0; i < NAME.length() - 1; i++) {
            text = text.splitText(1);
        }
        assertEquals(NAME.length(), getElement(doc, "NameID").getChildNodes().getLength());

        assertValuesAfterFromDom(doc, NAME, NAME);
    }

    @Test
    public void testFromDomComment() throws Exception {
        // A value split by a comment is rejected, rather than read as one of its parts
        Document doc = parseAssertion(PREFIX + "a<!--x-->dmin", NAME);
        OpenSAMLUtil.initSamlEngine();

        assertThrows(WSSecurityException.class, () -> OpenSAMLUtil.fromDom(doc.getDocumentElement()));
    }

    @Test
    public void testFromDomShortValues() throws Exception {
        Document doc = parseAssertion("admin", "admin");
        ((Text) getElement(doc, "NameID").getFirstChild()).splitText(1);
        ((Text) getElement(doc, "AttributeValue").getFirstChild()).splitText(1);

        assertValuesAfterFromDom(doc, "admin", "admin");
    }

    private static Document parseAssertion(String nameIdContent, String attributeValueContent) throws Exception {
        String xml = "<saml2:Assertion xmlns:saml2=\"" + SAML2_NS + "\""
            + " xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\""
            + " xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\""
            + " ID=\"_1\" IssueInstant=\"2026-01-01T00:00:00.000Z\" Version=\"2.0\">\n"
            + "  <saml2:Issuer>www.example.com</saml2:Issuer>\n"
            + "  <saml2:Subject><saml2:NameID>" + nameIdContent + "</saml2:NameID></saml2:Subject>\n"
            + "  <saml2:AttributeStatement><saml2:Attribute Name=\"name\"><?pi data?>\n"
            + "    <saml2:AttributeValue xsi:type=\"xsd:string\">" + attributeValueContent + "</saml2:AttributeValue>\n"
            + "  </saml2:Attribute></saml2:AttributeStatement>\n"
            + "</saml2:Assertion>";
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setCoalescing(false);
        factory.setIgnoringComments(false);
        return factory.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }

    private static Element getElement(Document doc, String localName) {
        return (Element) doc.getElementsByTagNameNS(SAML2_NS, localName).item(0);
    }

    private static void assertValuesAfterFromDom(Document doc, String nameId, String attributeValue)
        throws Exception {
        OpenSAMLUtil.initSamlEngine();
        String canonicalBefore = canonicalize(doc.getDocumentElement());

        Assertion assertion = (Assertion) OpenSAMLUtil.fromDom(doc.getDocumentElement());

        assertEquals(nameId, assertion.getSubject().getNameID().getValue());
        XSString value = (XSString) assertion.getAttributeStatements().get(0).getAttributes().get(0)
            .getAttributeValues().get(0);
        assertEquals(attributeValue, value.getValue());

        // Each run of character data is now a single Text node
        assertEquals(Node.TEXT_NODE, getElement(doc, "NameID").getFirstChild().getNodeType());
        assertEquals(nameId, getElement(doc, "NameID").getFirstChild().getNodeValue());
        assertEquals(attributeValue, getElement(doc, "AttributeValue").getFirstChild().getNodeValue());

        // and the canonical form, which a signature covers, is unchanged
        assertEquals(canonicalBefore, canonicalize(doc.getDocumentElement()));
    }

    private static String canonicalize(Element element) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Canonicalizer.getInstance(Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS).canonicalizeSubtree(element, out);
        return out.toString(StandardCharsets.UTF_8);
    }

    private static void assertRejectsDoctype(ParserPool parserPool) {
        String xxe = "<!DOCTYPE root [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><root>&xxe;</root>";
        assertThrows(Exception.class,
            () -> parserPool.parse(new ByteArrayInputStream(xxe.getBytes(StandardCharsets.UTF_8))));
    }

    private static void assertWss4jConfig() {
        assertTrue(XMLObjectProviderRegistrySupport.getUnmarshallerFactory()
                   .getUnmarshaller(X509Certificate.DEFAULT_ELEMENT_NAME) instanceof WSS4JXSBase64BinaryUnmarshaller);
        assertNotNull(XMLObjectProviderRegistrySupport.getBuilderFactory()
                      .getBuilder(new QName("urn:oasis:xacml:2.0:saml:assertion:schema:os", "XACMLAuthzDecisionStatement")));
    }

    /**
     * A DocumentBuilderFactory that does not support the "defer-node-expansion" feature
     */
    public static class NoDeferNodeExpansionDocumentBuilderFactory extends DocumentBuilderFactory {
        private final DocumentBuilderFactory delegate = DocumentBuilderFactory.newDefaultInstance();

        @Override
        public void setFeature(String name, boolean value) throws ParserConfigurationException {
            if (name.endsWith("defer-node-expansion")) {
                throw new ParserConfigurationException("Feature not supported: " + name);
            }
            delegate.setFeature(name, value);
        }

        @Override
        public boolean getFeature(String name) throws ParserConfigurationException {
            return delegate.getFeature(name);
        }

        @Override
        public DocumentBuilder newDocumentBuilder() throws ParserConfigurationException {
            return delegate.newDocumentBuilder();
        }

        @Override
        public void setAttribute(String name, Object value) {
            delegate.setAttribute(name, value);
        }

        @Override
        public Object getAttribute(String name) {
            return delegate.getAttribute(name);
        }

        @Override
        public void setNamespaceAware(boolean awareness) {
            delegate.setNamespaceAware(awareness);
        }

        @Override
        public void setValidating(boolean validating) {
            delegate.setValidating(validating);
        }

        @Override
        public void setIgnoringElementContentWhitespace(boolean whitespace) {
            delegate.setIgnoringElementContentWhitespace(whitespace);
        }

        @Override
        public void setExpandEntityReferences(boolean expandEntityRef) {
            delegate.setExpandEntityReferences(expandEntityRef);
        }

        @Override
        public void setIgnoringComments(boolean ignoreComments) {
            delegate.setIgnoringComments(ignoreComments);
        }

        @Override
        public void setCoalescing(boolean coalescing) {
            delegate.setCoalescing(coalescing);
        }

        @Override
        public void setSchema(Schema schema) {
            delegate.setSchema(schema);
        }

        @Override
        public void setXIncludeAware(boolean state) {
            delegate.setXIncludeAware(state);
        }
    }

}

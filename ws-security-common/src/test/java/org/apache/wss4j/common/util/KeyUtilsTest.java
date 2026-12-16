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

package org.apache.wss4j.common.util;

import java.security.PublicKey;

import javax.crypto.SecretKey;

import org.apache.wss4j.common.WSS4JConstants;
import org.apache.wss4j.common.crypto.WSProviderConfig;
import org.apache.wss4j.common.ext.WSSecurityException;
import org.apache.xml.security.signature.XMLSignature;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class KeyUtilsTest {

    @BeforeAll
    static void setUp() {
        WSProviderConfig.setXmlSecIgnoreLineBreak();
    }

    @Test
    void rejectsOversizedKeyForFixedLengthEncryptionAlgorithm() {
        byte[] rawKey = new byte[32];

        WSSecurityException exception = Assertions.assertThrows(WSSecurityException.class,
            () -> KeyUtils.prepareSecretKey(WSS4JConstants.AES_128, rawKey, true));

        Assertions.assertEquals(WSSecurityException.ErrorCode.INVALID_SECURITY, exception.getErrorCode());
    }

    @Test
    void rejectsUndersizedKeyForFixedLengthEncryptionAlgorithm() {
        byte[] rawKey = new byte[8];

        WSSecurityException exception = Assertions.assertThrows(WSSecurityException.class,
            () -> KeyUtils.prepareSecretKey(WSS4JConstants.AES_128, rawKey, true));

        Assertions.assertEquals(WSSecurityException.ErrorCode.INVALID_SECURITY, exception.getErrorCode());
    }

    @Test
    void acceptsExactLengthKeyForFixedLengthEncryptionAlgorithm() throws Exception {
        byte[] rawKey = new byte[16];

        SecretKey secretKey = KeyUtils.prepareSecretKey(WSS4JConstants.AES_128, rawKey);

        Assertions.assertArrayEquals(rawKey, secretKey.getEncoded());
    }

    @Test
    void rejectsOversizedKeyForGCMAlgorithm() {
        byte[] rawKey = new byte[32];

        WSSecurityException exception = Assertions.assertThrows(WSSecurityException.class,
            () -> KeyUtils.prepareSecretKey(WSS4JConstants.AES_128_GCM, rawKey, true));

        Assertions.assertEquals(WSSecurityException.ErrorCode.INVALID_SECURITY, exception.getErrorCode());
    }

    @Test
    void rejectsUndersizedKeyForGCMAlgorithm() {
        byte[] rawKey = new byte[8];

        WSSecurityException exception = Assertions.assertThrows(WSSecurityException.class,
            () -> KeyUtils.prepareSecretKey(WSS4JConstants.AES_128_GCM, rawKey, true));

        Assertions.assertEquals(WSSecurityException.ErrorCode.INVALID_SECURITY, exception.getErrorCode());
    }

    @Test
    void acceptsExactLengthKeyForGCMAlgorithm() throws Exception {
        byte[] rawKey = new byte[16];

        SecretKey secretKey = KeyUtils.prepareSecretKey(WSS4JConstants.AES_128_GCM, rawKey);

        Assertions.assertArrayEquals(rawKey, secretKey.getEncoded());
    }

    @Test
    void allowsVariableLengthKeyForHMAC() throws Exception {
        byte[] rawKey64 = new byte[64];
        byte[] rawKey20 = new byte[20];

        SecretKey secretKey64 = KeyUtils.prepareSecretKey(XMLSignature.ALGO_ID_MAC_HMAC_SHA256, rawKey64);
        SecretKey secretKey20 = KeyUtils.prepareSecretKey(XMLSignature.ALGO_ID_MAC_HMAC_SHA256, rawKey20);

        Assertions.assertArrayEquals(rawKey64, secretKey64.getEncoded());
        Assertions.assertArrayEquals(rawKey20, secretKey20.getEncoded());
    }

    @Test
    void rejectsOversizedKeyForHMAC() {
        byte[] rawKey = new byte[1025];

        WSSecurityException exception = Assertions.assertThrows(WSSecurityException.class,
            () -> KeyUtils.prepareSecretKey(XMLSignature.ALGO_ID_MAC_HMAC_SHA256, rawKey));

        Assertions.assertEquals(WSSecurityException.ErrorCode.INVALID_SECURITY, exception.getErrorCode());
    }

    @Test
    void rejectsNullRawKey() {
        WSSecurityException exception = Assertions.assertThrows(WSSecurityException.class,
            () -> KeyUtils.prepareSecretKey(WSS4JConstants.AES_128, null));

        Assertions.assertEquals(WSSecurityException.ErrorCode.INVALID_SECURITY, exception.getErrorCode());
    }

    @Test
    void allowsMismatchedKeyLengthWhenNotStrict() throws Exception {
        byte[] rawKey = new byte[16];

        SecretKey secretKey = KeyUtils.prepareSecretKey(WSS4JConstants.AES_256, rawKey);

        // The key is not truncated or padded, just wrapped as it is
        Assertions.assertArrayEquals(rawKey, secretKey.getEncoded());
    }

    @Test
    void doesNotTruncateOversizedKeyWhenNotStrict() throws Exception {
        byte[] rawKey = new byte[32];

        SecretKey secretKey = KeyUtils.prepareSecretKey(WSS4JConstants.AES_128, rawKey);

        Assertions.assertArrayEquals(rawKey, secretKey.getEncoded());
    }

    @Test
    void rejectsOversizedKeyWhenNotStrict() {
        byte[] rawKey = new byte[1025];

        WSSecurityException exception = Assertions.assertThrows(WSSecurityException.class,
            () -> KeyUtils.prepareSecretKey(WSS4JConstants.AES_128, rawKey));

        Assertions.assertEquals(WSSecurityException.ErrorCode.INVALID_SECURITY, exception.getErrorCode());
    }
    @ParameterizedTest
    @CsvSource({
        "ML-DSA,17,ML-DSA-44",
        "ML-DSA,18,ML-DSA-65",
        "ML-DSA,19,ML-DSA-87",
        "ML-KEM,1,ML-KEM-512",
        "ML-KEM,2,ML-KEM-768",
        "ML-KEM,3,ML-KEM-1024"
    })
    void getKeyAlgorithmReadsParameterSetOfFamilyOnlyKey(String family, int lastArc, String expected) {
        // a JDK key: named after the family, the parameter set is only in its encoding
        byte arcsPrefix = "ML-DSA".equals(family) ? (byte) 0x03 : (byte) 0x04;
        PublicKey key = new FamilyOnlyPublicKey(family, subjectPublicKeyInfo(arcsPrefix, (byte) lastArc));
        Assertions.assertEquals(expected, KeyUtils.getKeyAlgorithm(key));
    }

    @Test
    void getKeyAlgorithmKeepsNameOfUnknownOrNamedKey() {
        // an unknown OID under the ML-DSA name: left as it is
        PublicKey unknown = new FamilyOnlyPublicKey("ML-DSA", subjectPublicKeyInfo((byte) 0x03, (byte) 0x7F));
        Assertions.assertEquals("ML-DSA", KeyUtils.getKeyAlgorithm(unknown));
        // a BouncyCastle style key, already named after its parameter set
        PublicKey named = new FamilyOnlyPublicKey("ML-DSA-65", new byte[] {0x30, 0x00});
        Assertions.assertEquals("ML-DSA-65", KeyUtils.getKeyAlgorithm(named));
    }

    /**
     * SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.{arc}.{lastArc} }, BIT STRING }
     */
    private static byte[] subjectPublicKeyInfo(byte arc, byte lastArc) {
        return new byte[] {
            0x30, 0x12,
            0x30, 0x0B, 0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, arc, lastArc,
            0x03, 0x03, 0x00, 0x01, 0x02
        };
    }

    private static final class FamilyOnlyPublicKey implements PublicKey {
        private static final long serialVersionUID = 1L;
        private final String algorithm;
        private final byte[] encoded;

        FamilyOnlyPublicKey(String algorithm, byte[] encoded) {
            this.algorithm = algorithm;
            this.encoded = encoded;
        }

        @Override
        public String getAlgorithm() {
            return algorithm;
        }

        @Override
        public String getFormat() {
            return "X.509";
        }

        @Override
        public byte[] getEncoded() {
            return encoded.clone();
        }
    }
}

package com.simpury.cryptoplayer.Asymmetric;

import com.simpury.cryptoplayer.Digest.SHAUtil;
import org.bouncycastle.util.encoders.Base64;
import sun.misc.BASE64Decoder;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

public class RSAUtil {
    public static class Signature {
        /**
         *  verifySignature RSA公钥验签
         * @param bSignBlock   byte[] 摘要
         * @param signRes      byte[] 请求签名
         * @param strPublicKey String 公钥字符串
         * @return verifyRes boolean 验签结果
         */
        public static boolean verifySignature(byte[] bSignBlock, byte[] signRes, String strPublicKey){
            try {
                X509EncodedKeySpec bobPubKeySpec =
                        new X509EncodedKeySpec(Base64.decode(strPublicKey));
                KeyFactory keyFactory = KeyFactory.getInstance("RSA");
                PublicKey publicKey = keyFactory.generatePublic(bobPubKeySpec);

                java.security.Signature signature = java.security.Signature.getInstance("SHA256WithRSA");
                signature.initVerify(publicKey);
                signature.update(bSignBlock);
                return signature.verify(signRes);
            } catch (NoSuchAlgorithmException | InvalidKeySpecException
                     | InvalidKeyException | SignatureException e) {
                e.printStackTrace();
            }
            return false;
        }
        /**
         * genSignatrue 生成RSA签名结果
         * @param   bSignBlock  byte[] 待签名byte数组
         * @param   strPriKey   String RSA私钥
         * @return  signature   byte[] 签名结果
         */
        public static byte[] genSignatrue(byte[] bSignBlock, String strPriKey) {
            try {
                PKCS8EncodedKeySpec priPKCS8 = new PKCS8EncodedKeySpec(Base64.decode(strPriKey));
                KeyFactory keyf = KeyFactory.getInstance("RSA");
                PrivateKey privateKey = keyf.generatePrivate(priPKCS8);
                // 构建签名，由证书指定签名算法
                java.security.Signature signature = java.security.Signature.getInstance("SHA256WithRSA");
                // 初始化签名，由私钥构建
                signature.initSign(privateKey);
                signature.update(bSignBlock);
                return signature.sign();
            } catch (NoSuchAlgorithmException | InvalidKeySpecException
                     | InvalidKeyException | SignatureException e) {
                e.printStackTrace();
            }
            return new byte[0];
        }
        /**
         *  verifySignature RSA公钥验签
         * @param bSignBlock   byte[] 摘要
         * @param signRes      byte[] 请求签名
         * @param strCerFile String 证书字符串
         * @return verifyRes boolean 验签结果
         */
        public static boolean verifySignatureWithCer(byte[] bSignBlock, byte[] signRes, String strCerFile){
            try {
                InputStream cerin = new ByteArrayInputStream(new BASE64Decoder().decodeBuffer(strCerFile));
                CertificateFactory cerFactory = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate)cerFactory.generateCertificate(cerin);
                PublicKey publicKey = cert.getPublicKey();

                java.security.Signature signature = java.security.Signature.getInstance("SHA256WithRSA");
                signature.initVerify(publicKey);
                signature.update(bSignBlock);
                return signature.verify(signRes);
            } catch (NoSuchAlgorithmException | InvalidKeyException | SignatureException | IOException e) {
            }
            return false;
        }
    }

    public static class Crypto {
        /**
         * decryptData RSA私钥解密
         * @param   encData     byte[] 密文数据
         * @param   strPriKey   String RSA私钥
         * @return  decData     byte[] 解密结果
         */
        public static byte[] decryptData(byte[] encData, String strPriKey) {
            try {
                PKCS8EncodedKeySpec priPKCS8 = new PKCS8EncodedKeySpec(Base64.decode(strPriKey));
                KeyFactory keyf = KeyFactory.getInstance("RSA");
                PrivateKey privateKey = keyf.generatePrivate(priPKCS8);

                Cipher cipher = Cipher.getInstance("RSA");
                cipher.init(Cipher.DECRYPT_MODE, privateKey);
                return cipher.doFinal(encData);

            } catch (NoSuchAlgorithmException | InvalidKeySpecException | InvalidKeyException |
                     NoSuchPaddingException | IllegalBlockSizeException | BadPaddingException e) {
                e.printStackTrace();
            }
            return new byte[0];
        }
        /**
         *  encryptData RSA公钥加密
         * @param rowData      byte[] 待加密数据
         * @param strPublicKey String 公钥字符串
         * @return encData     byte[] 加密后数据
         */
        public static byte[] encryptData(byte[] rowData, String strPublicKey) {
            try {
                // 取得公钥
                X509EncodedKeySpec bobPubKeySpec = new X509EncodedKeySpec(Base64.decode(strPublicKey));
                KeyFactory keyFactory = KeyFactory.getInstance("RSA");
                PublicKey publicKey = keyFactory.generatePublic(bobPubKeySpec);

                // 对数据加密
                Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
                System.out.println(publicKey.getAlgorithm());
                cipher.init(Cipher.ENCRYPT_MODE, publicKey);

                return cipher.doFinal(rowData);
            } catch (NoSuchPaddingException | IllegalBlockSizeException | NoSuchAlgorithmException |
                     InvalidKeySpecException | BadPaddingException | InvalidKeyException e) {
                e.printStackTrace();
            }
            return new byte[0];
        }
    }

    public static void main(String[] args) throws Exception {
        String singb = "cerFile=MIIEEDCCAvigAwIBAgIFEHUwcVkwDQYJKoZIhvcNAQEFBQAwITELMAkGA1UEBhMCQ04xEjAQBgNVBAoTCUNGQ0EgT0NBMTAeFw0xNzAxMTMwNTUxMjNaFw0yMjAxMTMwNTUxMjNaMH0xCzAJBgNVBAYTAmNuMRIwEAYDVQQKEwlDRkNBIE9DQTExDjAMBgNVBAsTBWN1cG9wMRQwEgYDVQQLEwtFbnRlcnByaXNlczE0MDIGA1UEAxQrMDQxQDgzMTAwMDAwMDAwODMwNDBAemdianNhc3M6U0lHTkAwMDAwMDAwMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJicuH4nnoKiMx6QVL7FM7yS8FqHxtO91Vfg59PjWWgoPSgurJZRTspN23xldQC9Kvnxp5Gn4csQY7nZ7pffoF/AaY4QnRQ5ezJsN9451SNPIvJ2oqvBQd7yvvnf8KXI1Olp3b/iXwrG7tDLfKFrASHg4TR7EXjWtIlQN2/JUcIg/G/a2s4htcwqhl/LC0Ss9xixoW9IRvWQn3upT2J88AkevwwudCdSRwTfGRBhHEIf1BNtsW3Lzbbpxhg4OGSGSFwhHwawEkQrAsqdpC7Xr6srONe6gAKdk5S0Oj44XztUbi4qVPckydn3z7LD8uQRGd7rbq88jPBlygoZg0y6FXcCAwEAAaOB8jCB7zAfBgNVHSMEGDAWgBTR2+mIguXdGo9MqgCMvnzyqxv22TBIBgNVHSAEQTA/MD0GCGCBHIbvKgEBMDEwLwYIKwYBBQUHAgEWI2h0dHA6Ly93d3cuY2ZjYS5jb20uY24vdXMvdXMtMTQuaHRtMDcGA1UdHwQwMC4wLKAqoCiGJmh0dHA6Ly9jcmwuY2ZjYS5jb20uY24vUlNBL2NybDU3NjAuY3JsMAsGA1UdDwQEAwID6DAdBgNVHQ4EFgQU2WZnPUr7ZKku9BFhsV2DPjmrz1cwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMEMA0GCSqGSIb3DQEBBQUAA4IBAQCF8I/eSn646rR9+gR4fmlNoiaburWlJLEToHa6g66QqcJ2mli6wVwnkwXeJal7EZHMihNG3Kg6t6Jm9aKxQE90HByt9/87r4E4k97QPViIDqBZ4U1B/irwsUO79oma7BadZICGO39ROYrni9zIGosMDukfRtRsBbYtsc+NmEsO0UFHTvAubUo0VtPydoaePeIWnnI/BdM8plX4TWy6AGntfYplUHgCSdjQ+4v86u86rIUFVCeigDM8/qguK4rjC+D8dcSgGCSPgXUygF/KXDZ5USYrbFQDfHu9v1mutalpVsKeyMGKuegrzKihRT8YOstMTTyE3mavSDLUKcIStpbS&cerVer=01&encryptData=EPtMvLHmXrtDJkXPz6FIZg3D0mwTCngr4wxSQTz8OLAfJdjnDr29AQuWTOipJV6Q&queryId=00000GJ2202202171702360469&sendInsCode=SASS0001&txnType=SA008&version=2.0&";
        String sinRes = "IwIieTKd6A6soMNYAYXJhT8AEy83Vae/1SGqJKqwTW+xmH9ewQ9jGoks5qN1laPeVJdykC4lbA6KAzDGGtUgQiumxBgon/TCH2GcvvsF0bEBF8s/fjCMdySLwbubMWOn+AXjQdWmH9qSwMTT5dCs3o9jnf5mClpwWsGIAyAwb6ZsdR1JJHfRU7XeSE/aWWD+OrFn117E8JSVbTh34+KSOsPd8CJZ3I1kXAhB1Vsokm6412ITHs8+wvVA2Z+oZ3oPw2FAJex6dilsOLyMEBzaE8ucJyRuHsx2S2NO/61GGQ54jzE8Sg58f0GNAt1tGD9jhGMzd2JrNQAKN6zqLKQ7hw==";
        String cerFile = "MIIEEDCCAvigAwIBAgIFEHUwcVkwDQYJKoZIhvcNAQEFBQAwITELMAkGA1UEBhMCQ04xEjAQBgNVBAoTCUNGQ0EgT0NBMTAeFw0xNzAxMTMwNTUxMjNaFw0yMjAxMTMwNTUxMjNaMH0xCzAJBgNVBAYTAmNuMRIwEAYDVQQKEwlDRkNBIE9DQTExDjAMBgNVBAsTBWN1cG9wMRQwEgYDVQQLEwtFbnRlcnByaXNlczE0MDIGA1UEAxQrMDQxQDgzMTAwMDAwMDAwODMwNDBAemdianNhc3M6U0lHTkAwMDAwMDAwMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJicuH4nnoKiMx6QVL7FM7yS8FqHxtO91Vfg59PjWWgoPSgurJZRTspN23xldQC9Kvnxp5Gn4csQY7nZ7pffoF/AaY4QnRQ5ezJsN9451SNPIvJ2oqvBQd7yvvnf8KXI1Olp3b/iXwrG7tDLfKFrASHg4TR7EXjWtIlQN2/JUcIg/G/a2s4htcwqhl/LC0Ss9xixoW9IRvWQn3upT2J88AkevwwudCdSRwTfGRBhHEIf1BNtsW3Lzbbpxhg4OGSGSFwhHwawEkQrAsqdpC7Xr6srONe6gAKdk5S0Oj44XztUbi4qVPckydn3z7LD8uQRGd7rbq88jPBlygoZg0y6FXcCAwEAAaOB8jCB7zAfBgNVHSMEGDAWgBTR2+mIguXdGo9MqgCMvnzyqxv22TBIBgNVHSAEQTA/MD0GCGCBHIbvKgEBMDEwLwYIKwYBBQUHAgEWI2h0dHA6Ly93d3cuY2ZjYS5jb20uY24vdXMvdXMtMTQuaHRtMDcGA1UdHwQwMC4wLKAqoCiGJmh0dHA6Ly9jcmwuY2ZjYS5jb20uY24vUlNBL2NybDU3NjAuY3JsMAsGA1UdDwQEAwID6DAdBgNVHQ4EFgQU2WZnPUr7ZKku9BFhsV2DPjmrz1cwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMEMA0GCSqGSIb3DQEBBQUAA4IBAQCF8I/eSn646rR9+gR4fmlNoiaburWlJLEToHa6g66QqcJ2mli6wVwnkwXeJal7EZHMihNG3Kg6t6Jm9aKxQE90HByt9/87r4E4k97QPViIDqBZ4U1B/irwsUO79oma7BadZICGO39ROYrni9zIGosMDukfRtRsBbYtsc+NmEsO0UFHTvAubUo0VtPydoaePeIWnnI/BdM8plX4TWy6AGntfYplUHgCSdjQ+4v86u86rIUFVCeigDM8/qguK4rjC+D8dcSgGCSPgXUygF/KXDZ5USYrbFQDfHu9v1mutalpVsKeyMGKuegrzKihRT8YOstMTTyE3mavSDLUKcIStpbS";
        System.out.println(RSAUtil.Signature.verifySignatureWithCer(SHAUtil.encodeSHA256(singb.getBytes()), new BASE64Decoder().decodeBuffer(sinRes), cerFile));
    }
}

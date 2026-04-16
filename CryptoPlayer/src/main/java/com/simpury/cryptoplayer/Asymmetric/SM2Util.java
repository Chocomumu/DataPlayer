package com.simpury.cryptoplayer.Asymmetric;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.gm.GMNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.engines.SM2Engine;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPrivateKey;
import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPublicKey;
import org.bouncycastle.jcajce.spec.SM2ParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECParameterSpec;
import org.bouncycastle.util.encoders.Base64;
import org.bouncycastle.util.encoders.Hex;

import java.io.IOException;
import java.math.BigInteger;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

public class SM2Util {

    public static final int RS_LEN = 32;
    private static byte[] bigIntToFixexLengthBytes(BigInteger rOrS){
        // for sm2p256v1, n is 00fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123,
        // r and s are the result of mod n, so they should be less than n and have length<=32
        byte[] rs = rOrS.toByteArray();
        if(rs.length == RS_LEN) return rs;
        else if(rs.length == RS_LEN + 1 && rs[0] == 0) return Arrays.copyOfRange(rs, 1, RS_LEN + 1);
        else if(rs.length < RS_LEN) {
            byte[] result = new byte[RS_LEN];
            Arrays.fill(result, (byte)0);
            System.arraycopy(rs, 0, result, RS_LEN - rs.length, rs.length);
            return result;
        } else {
            throw new RuntimeException("err rs: " + Hex.toHexString(rs));
        }
    }
    /**
     * BC的SM3withSM2签名得到的结果的rs是asn1格式的，这个方法转化成直接拼接r||s
     * @param rsDer rs in asn1 format
     * @return sign result in plain byte array
     */
    public static byte[] rsAsn1ToPlainByteArray(byte[] rsDer){
        ASN1Sequence seq = ASN1Sequence.getInstance(rsDer);
        byte[] r = bigIntToFixexLengthBytes(ASN1Integer.getInstance(seq.getObjectAt(0)).getValue());
        byte[] s = bigIntToFixexLengthBytes(ASN1Integer.getInstance(seq.getObjectAt(1)).getValue());
        byte[] result = new byte[RS_LEN * 2];
        System.arraycopy(r, 0, result, 0, r.length);
        System.arraycopy(s, 0, result, RS_LEN, s.length);
        return result;
    }
    /**
     * BC的SM3withSM2验签要的rs是asn1格式的，这个方法将直接拼接r||s的字节数组转化成asn1格式
     * @param sign in plain byte array
     * @return rs result in asn1 format
     */
    public static byte[] rsPlainByteArrayToAsn1(byte[] sign){
        if(sign.length != RS_LEN * 2) throw new RuntimeException("err rs. ");
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(sign, 0, RS_LEN));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(sign, RS_LEN, RS_LEN * 2));
        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(new ASN1Integer(r));
        v.add(new ASN1Integer(s));
        try {
            return new DERSequence(v).getEncoded("DER");
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }
    public static class Signature {
        static{
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null){
                System.out.println("security provider BC not found");
                Security.addProvider(new BouncyCastleProvider());
            }
            else {
                System.out.println("security provider BC exists!");
            }
        }
        /**
         *  verifySignature SM2公钥验签
         * @param bSignBlock   byte[] 摘要
         * @param signRes      byte[] 请求签名
         * @param strPublicKey String 公钥字符串
         * @return verifyRes boolean 验签结果
         */
        public static boolean verifySignature(byte[] bSignBlock, byte[] signRes, String strPublicKey, byte[] userId){
            X509EncodedKeySpec bobPubKeySpec;
            try {
                bobPubKeySpec = new java.security.spec.X509EncodedKeySpec(
                        Base64.decode(strPublicKey));
                KeyFactory keyFactory = java.security.KeyFactory.getInstance("EC","BC");

                ECPublicKey publicKey = (ECPublicKey)keyFactory.generatePublic(bobPubKeySpec);

                SM2ParameterSpec parameterSpec = new SM2ParameterSpec(userId);
                java.security.Signature signature = java.security.Signature.getInstance("SM3WITHSM2");
                signature.setParameter(parameterSpec);
                signature.initVerify(publicKey);
                System.out.println("publicKey:" + publicKey);
                signature.update(bSignBlock);
                byte[] sign2 = SM2Util.rsPlainByteArrayToAsn1(signRes);
                return signature.verify(sign2);
            } catch (Exception e) {
                System.err.println("Fail: signByPriKeyGM" + e);
            }
            return false;
        }
        /**
         * genSignatrue 生成SM2签名结果
         * @param   bSignBlock  byte[] 待签名byte数组
         * @param   strPriKey   String RSA私钥
         * @return  signature   byte[] 签名结果
         */
        public static byte[] genSignatrue(byte[] bSignBlock, String strPriKey, byte[] userId) {
            byte[] signRes1 = null;
            byte[] signRes2 = null;
            try {
                PKCS8EncodedKeySpec priPKCS8 = new PKCS8EncodedKeySpec(Base64.decode(strPriKey));
                KeyFactory keyf = KeyFactory.getInstance("EC","BC");
                PrivateKey privateKey = keyf.generatePrivate(priPKCS8);

                // 构建签名，由证书指定签名算法
                SM2ParameterSpec parameterSpec = new SM2ParameterSpec(userId);
                java.security.Signature signature = java.security.Signature.getInstance("SM3WITHSM2");
                signature.setParameter(parameterSpec);

                // 初始化签名，由私钥构建
                signature.initSign(privateKey);

                signature.update(bSignBlock);
                signRes1=signature.sign();

                //此时的签名串为ASN.1格式

                signRes2 = SM2Util.rsAsn1ToPlainByteArray(signRes1);
            } catch (Exception e) {
                System.err.println("Fail: signByPriKeyGM" + e);
            }
            return signRes2;
        }

    }
    public static class Crypto {
        private static X9ECParameters x9ECParameters = GMNamedCurves.getByName("sm2p256v1");
        private static ECDomainParameters ecDomainParameters = new ECDomainParameters(x9ECParameters.getCurve(), x9ECParameters.getG(), x9ECParameters.getN());
        private static ECParameterSpec ecParameterSpec = new ECParameterSpec(x9ECParameters.getCurve(), x9ECParameters.getG(), x9ECParameters.getN());
        static {
            if (Security.getProvider("BC") == null) {
                Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
            }
        }
        /**
         * decryptData SM2私钥解密
         * @param   encData     byte[] 密文数据
         * @param   strPriKey   String RSA私钥
         * @return  decData     byte[] 解密结果
         */
        public static byte[] decryptData(byte[] encData, String strPriKey) {
            try {
                PKCS8EncodedKeySpec priPKCS8 = new PKCS8EncodedKeySpec(Base64.decode(strPriKey));
                KeyFactory keyf = KeyFactory.getInstance("EC", "BC");
                PrivateKey privateKey = keyf.generatePrivate(priPKCS8);

                Security.setProperty("crypto.policy", "unlimited");
                BCECPrivateKey localECPrivateKey = (BCECPrivateKey) privateKey;
                ECPrivateKeyParameters ecPrivateKeyParameters = new ECPrivateKeyParameters(localECPrivateKey.getD(), ecDomainParameters);

                SM2Engine sm2Engine = new SM2Engine();
                sm2Engine.init(false, ecPrivateKeyParameters);

                int encDataLen = encData.length;
                byte[] encDataWith04 = new byte[encDataLen + 1];
                //System.arraycopy("4".getBytes(), 0, encDataWith04, 0, 1);
                encDataWith04[0] = 0x04;
                System.arraycopy(encData, 0, encDataWith04, 1, encDataLen);

                return sm2Engine.processBlock(encDataWith04, 0, encDataWith04.length);
            } catch (Exception e) {
                System.out.println(e.getMessage());
            }
            return new byte[0];
        }
        /**
         *  encryptData SM2公钥加密
         * @param rowData      byte[] 待加密数据
         * @param strPublicKey String 公钥字符串
         * @return encData     byte[] 加密后数据
         */
        public static byte[] encryptData(byte[] rowData, String strPublicKey) {
            try {
                X509EncodedKeySpec bobPubKeySpec =
                        new java.security.spec.X509EncodedKeySpec(Base64.decode(strPublicKey));
                KeyFactory keyFactory = java.security.KeyFactory.getInstance("EC","BC");
                ECPublicKey publicKey = (ECPublicKey)keyFactory.generatePublic(bobPubKeySpec);

                BCECPublicKey localECPublicKey = (BCECPublicKey) publicKey;
                ECPublicKeyParameters ecPublicKeyParameters = new ECPublicKeyParameters(localECPublicKey.getQ(), ecDomainParameters);
                SM2Engine sm2Engine = new SM2Engine();
                sm2Engine.init(true, new ParametersWithRandom(ecPublicKeyParameters, new SecureRandom()));

                byte[] encDataWith04 = sm2Engine.processBlock(rowData, 0, rowData.length);
                //去掉BC算法产生的第一位：04
                byte[] encData = new byte[encDataWith04.length-1];
                System.arraycopy(encDataWith04, 1, encData, 0, encDataWith04.length-1);

                return encData;
            } catch (Exception e) {
                System.out.println(e.getMessage());
            }
            return new byte[0];
        }
    }
}

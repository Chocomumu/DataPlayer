package com.simpury.cryptoplayer.Symmetric;

import com.simpury.cryptoplayer.PadUtil;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.Security;

public class SM4Util {
    public static SecretKeySpec getSm4Key(byte[] key) {
        if (key.length != 16) {
            System.out.println("SM4's key should be 16bytes, 128bits");
        }
        return new SecretKeySpec(key, "SM4");
    }
    /**
     * encryptData SM4加密数据
     *
     * @param key         byte[] 密钥
     * @param rowData     byte[] 待加密数据
     * @return encData    byte[] 加密后数据
     */
    public static byte[] encryptData(byte[] key, byte[] rowData) {
        byte[] res = null;
        String algorithm = "SM4/ECB/NoPadding";
        //String algorithm = "SM4";
        try {
            Security.addProvider(new BouncyCastleProvider());
            double version = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME).getVersion();
            //Cipher cipher = Cipher.getInstance(algorithm);
            //Cipher cipher = Cipher.getInstance(algorithm,new BouncyCastleProvider());
            Cipher cipher = Cipher.getInstance(algorithm,"BC");
            SecretKeySpec secretKeySpec = getSm4Key(key);
            //Cipher cipher = Cipher.getInstance(algorithm);
            //SecretKeySpec secretKeySpec = getSm4Key(key锛?"SM4");
            byte[] padData = PadUtil.zeroPaddingData(rowData, 16);
            cipher.init(Cipher.ENCRYPT_MODE, secretKeySpec);
            res = cipher.doFinal(padData);
        } catch (Exception e) {
            System.out.println("Fail: Sm4 Ecb Encrypt" + e);
        }
        return res;
    }

    /**
     * decryptData SM4解密数据
     *
     * @param key         byte[] 密钥
     * @param encData     byte[] 待解密数据
     * @return decData    byte[] 解密后数据
     */
    public static byte[] decryptData(byte[] key, byte[] encData) {
        byte[] res = null;
        String algorithm = "SM4/ECB/NoPadding";
        try {
            Security.addProvider(new BouncyCastleProvider());
            double version = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME).getVersion();
            Cipher cipher = Cipher.getInstance(algorithm,"BC");
            SecretKeySpec secretKeySpec = getSm4Key(key);
            cipher.init(Cipher.DECRYPT_MODE, secretKeySpec);
            res = cipher.doFinal(encData);
        } catch (Exception e) {
            System.out.println("Fail: Sm4 Ecb Decrypt" + e);
        }
        return res;
    }
    /**
     * encryptData SM4加密数据
     *
     * @param key         byte[] 密钥
     * @param rowData     byte[] 待加密数据
     * @return encData    byte[] 加密后数据
     */
    public static byte[] encryptData7(byte[] key, byte[] rowData) {
        byte[] res = null;
        String algorithm = "SM4/ECB/NoPadding";
        //String algorithm = "SM4";
        try {
            Security.addProvider(new BouncyCastleProvider());
            double version = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME).getVersion();
            //Cipher cipher = Cipher.getInstance(algorithm);
            //Cipher cipher = Cipher.getInstance(algorithm,new BouncyCastleProvider());
            Cipher cipher = Cipher.getInstance(algorithm,"BC");
            SecretKeySpec secretKeySpec = getSm4Key(key);
            //Cipher cipher = Cipher.getInstance(algorithm);
            //SecretKeySpec secretKeySpec = getSm4Key(key锛?"SM4");
            byte[] padData = PadUtil.PKCS7Padding.encoder(rowData, 16);
            cipher.init(Cipher.ENCRYPT_MODE, secretKeySpec);
            res = cipher.doFinal(padData);
        } catch (Exception e) {
            System.out.println("Fail: Sm4 Ecb Encrypt" + e);
        }
        return res;
    }

    /**
     * decryptData SM4解密数据
     *
     * @param key         byte[] 密钥
     * @param encData     byte[] 待解密数据
     * @return decData    byte[] 解密后数据
     */
    public static byte[] decryptData7(byte[] key, byte[] encData) {
        byte[] dec_data = null;
        byte[] res = null;
        String algorithm = "SM4/ECB/NoPadding";
        try {
            Security.addProvider(new BouncyCastleProvider());
            double version = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME).getVersion();
            Cipher cipher = Cipher.getInstance(algorithm,"BC");
            SecretKeySpec secretKeySpec = getSm4Key(key);
            cipher.init(Cipher.DECRYPT_MODE, secretKeySpec);
            dec_data = cipher.doFinal(encData);
            res = PadUtil.PKCS7Padding.decoder(dec_data);
        } catch (Exception e) {
            System.out.println("Fail: Sm4 Ecb Decrypt" + e);
        }
        return res;
    }
}

package com.simpury.cryptoplayer.Symmetric;

import com.simpury.cryptoplayer.PadUtil;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public class TriDESUtil {
    /**
     * expand3DESKey 处理3DES的密钥，获取24字节的3DES密钥
     *
     * @param key 原密钥
     * @return triDESKey    24字节的3DES密钥
     */
    private static byte[] expand3DESKey(byte[] key) {
        if (null == key || (24 != key.length && 16 != key.length)) {
            System.out.println("[error]The length of key is illegal, which is " + key.length + ".");
            return new byte[0];
        }
        byte[] triDESKey = new byte[24];
        if (key.length == 16) {
            /* 两倍长密钥 */
            System.arraycopy(key, 0, triDESKey, 0, key.length);
            System.arraycopy(key, 0, triDESKey, key.length, 8);
        } else {
            System.arraycopy(key, 0, triDESKey, 0, 24);
        }
        return triDESKey;
    }

    /**
     * encryptData 3DES加密数据
     *
     * @param key     byte[] 密钥
     * @param rowData byte[] 待加密数据
     * @return encData    byte[] 加密后数据
     */
    public static byte[] encryptData(byte[] key, byte[] rowData) {
        /* 生成24字节的3DES密钥 */
        byte[] triDESKey = expand3DESKey(key);
        if (0 == triDESKey.length) {
            System.out.println("[error]Fail to call expandKey!");
            return new byte[0];
        }
        /* 待加密数据对齐，填补0x00，3DES算法对齐大小为8字节 */
        byte[] paddedData = PadUtil.zeroPaddingData(rowData, 8);
        if (0 == paddedData.length) {
            System.out.println("[error]The length of key is illegal, which is " + key.length + ".");
            return new byte[0];
        }

        /* 使用3DES进行加密 */
        try {
            /* 密钥 */
            SecretKey deskey = new SecretKeySpec(triDESKey, "DESede");
            /* 进行加密 */
            Cipher c1 = Cipher.getInstance("DESede/ECB/NoPadding");
            c1.init(Cipher.ENCRYPT_MODE, deskey);
            return c1.doFinal(paddedData);

        } catch (java.security.NoSuchAlgorithmException e1) {
            // System.out.println("[error]NoSuchAlgorithmException");
            e1.printStackTrace();
        } catch (javax.crypto.NoSuchPaddingException e2) {
            // System.out.println("[error]NoSuchPaddingException");
            e2.printStackTrace();
        } catch (Exception e3) {
            e3.printStackTrace();
        }
        return new byte[0];
    }

    /**
     * decryptData 3DES解密数据
     *
     * @param key     byte[] 密钥
     * @param encData byte[] 待解密数据
     * @return decData    byte[] 解密后数据
     */
    public static byte[] decryptData(byte[] key, byte[] encData) {
        /* 生成24字节的3DES密钥 */
        byte[] triDESKey = expand3DESKey(key);
        if (0 == triDESKey.length) {
            // System.out.println("[error]Fail to call expandKey!");
            return new byte[0];
        }

        /* 使用3DES进行解密 */
        try {
            /* 处理密钥 */
            SecretKey deskey = new SecretKeySpec(triDESKey, "DESede");
            /* 进行解密 */
            Cipher c1 = Cipher.getInstance("DESede/ECB/NoPadding");
            c1.init(Cipher.DECRYPT_MODE, deskey);
            return c1.doFinal(encData);

        } catch (java.security.NoSuchAlgorithmException e1) {
            e1.printStackTrace();
        } catch (javax.crypto.NoSuchPaddingException e2) {
            e2.printStackTrace();
        } catch (Exception e3) {
            e3.printStackTrace();
        }
        return new byte[0];
    }
}

package com.simpury.cryptoplayer;


import java.util.Arrays;

public class PadUtil {
    /**
     * zeroPaddingData  使用0x00填充数据
     * @param   data        原始数据
     * @param   paddingSize 对齐基数
     * @return  paddedData  填充后的数据，若失败返回长度为0的byte数组
     */
    public static byte[] zeroPaddingData(byte[] data, int paddingSize) {
        // System.out.println("Function paddingData()");
        if (null == data || 0 == data.length)
        {
            // System.out.println("[error]The data inputted is empty.");
            return new byte[0];
        }
        if (0 == data.length % paddingSize)
        {
            // System.out.println("[great]The data need not padding operation.");
            return data;
        }
        int paddedLength = data.length - data.length % paddingSize + paddingSize;
        byte[] paddedData = new byte[paddedLength];
        System.arraycopy(data, 0, paddedData, 0, data.length);
        return paddedData;
    }

    public static class ZeroPadding {
        /**
         * encoder  使用对齐长度填充数据
         * @param   data        原始数据
         * @param   paddingSize 对齐基数
         * @return  paddedData  填充后的数据，若失败返回长度为0的byte数组
         */
        public static byte[] encoder(byte[] data, int paddingSize) {
            // System.out.println("Function paddingData()");
            if (null == data || 0 == data.length)
            {
                // System.out.println("[error]The data inputted is empty.");
                return new byte[0];
            }
            if (0 == data.length % paddingSize)
            {
                // System.out.println("[great]The data need not padding operation.");
                return data;
            }
            int paddedLength = data.length - data.length % paddingSize + paddingSize;
            byte[] paddedData = new byte[paddedLength];
            System.arraycopy(data, 0, paddedData, 0, data.length);
            return paddedData;
        }
        /**
         * decoder  使用对齐长度填充数据
         * @param   data          原始数据
         * @return  unpaddedData  删除填充后的数据，若失败返回长度为0的byte数组
         */
        public static byte[] decoder(byte[] data) {

            int extendedLength = data[data.length - 1];
            int unpaddedLength = data.length - extendedLength;
            if (unpaddedLength <= 0)
            {
                // System.out.println("[great]The data need not padding operation.");
                return new byte[0];
            }
            byte[] unpaddedData = new byte[unpaddedLength];
            System.arraycopy(data, 0, unpaddedData, 0, unpaddedLength);
            return unpaddedData;
        }
    }

    public static class PKCS7Padding {
        /**
         * encoder  使用对齐长度填充数据
         * @param   data        原始数据
         * @param   paddingSize 对齐基数
         * @return  paddedData  填充后的数据，若失败返回长度为0的byte数组
         */
        public static byte[] encoder(byte[] data, int paddingSize) {
            // System.out.println("Function paddingData()");
            if (null == data || 0 == data.length)
            {
                // System.out.println("[error]The data inputted is empty.");
                return new byte[0];
            }
            if (paddingSize < 2 || paddingSize > 256)
            {
                // System.out.println("[great]The data need not padding operation.");
                return new byte[0];
            }
            int extendedLength = paddingSize - data.length % paddingSize;
            int paddedLength = data.length + extendedLength;
            byte[] paddedData = new byte[paddedLength];
            System.arraycopy(data, 0, paddedData, 0, data.length);
            Arrays.fill(paddedData, data.length, paddedLength, (byte)(0xFF & extendedLength));
            return paddedData;
        }
        /**
         * decoder  使用对齐长度填充数据
         * @param   data          原始数据
         * @return  unpaddedData  删除填充后的数据，若失败返回长度为0的byte数组
         */
        public static byte[] decoder(byte[] data) {

            int extendedLength = (int)data[data.length - 1];
            System.out.println("extendedLength:" + extendedLength);
            int unpaddedLength = data.length - extendedLength;
            if (unpaddedLength <= 0)
            {
                // System.out.println("[great]The data need not padding operation.");
                return new byte[0];
            }
            byte[] unpaddedData = new byte[unpaddedLength];
            System.arraycopy(data, 0, unpaddedData, 0, unpaddedLength);
            return unpaddedData;
        }
    }
}

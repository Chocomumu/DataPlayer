package com.simpury.byteplayer.coder;

import com.simpury.byteplayer.constants.Base64Mode;
import com.simpury.byteplayer.interfaces.ByteCoder;

public class Base64Coder implements ByteCoder {

    private Base64Mode mode = Base64Mode.STANDARD;

    public Base64Coder() {
    }

    public Base64Coder(Base64Mode mode) {
        this.mode = mode;
    }

    // RFC 4648标准Base64字符集
    private static final char[] STANDARD_CHARSET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();
    // URL安全Base64字符集（替换+为-，/为_）
    private static final char[] URL_SAFE_CHARSET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray();
    // 反向映射表：字符→对应6位值（优化解码效率）
    private static final int[] REVERSE_MAP = new int[128];

    // 静态初始化反向映射表
    static {
        // 初始化所有值为-1（表示无效字符）
        for (int i = 0; i < REVERSE_MAP.length; i++) {
            REVERSE_MAP[i] = -1;
        }
        // 填充标准字符集的反向映射
        for (int i = 0; i < STANDARD_CHARSET.length; i++) {
            REVERSE_MAP[STANDARD_CHARSET[i]] = i;
        }
        // 补充URL安全字符的反向映射（-和_）
        REVERSE_MAP['-'] = REVERSE_MAP['+']; // - 对应 + 的值（62）
        REVERSE_MAP['_'] = REVERSE_MAP['/']; // _ 对应 / 的值（63）
    }

    protected static final byte[] stdBase64Table =
            {
                    (byte) '0', (byte) '1', (byte) '2', (byte) '3', (byte) '4', (byte) '5', (byte) '6', (byte) '7',
                    (byte) '8', (byte) '9', (byte) 'a', (byte) 'b', (byte) 'c', (byte) 'd', (byte) 'e', (byte) 'f'
            };

    /**
     * encoder 将字节数据转换为hex显示
     *
     * @param input 原数据
     * @return hexByte
     */
    @Override
    public byte[] encode(byte[] input) {
        if (null == input || 0 == input.length) {
            return null;
        }
        byte[] hexTable = new byte[16];
        return hexTable;
    }

    /**
     * decoder 将base64字节数据转换为byte数组数据
     *
     * @param input 原数据
     * @return byteBuffer
     */
    @Override
    public byte[] decode(byte[] input) {
        String base64Str = new String(input);
        if (base64Str == null || base64Str.isEmpty()) {
            return new byte[0];
        }

        // 预处理：移除所有非Base64字符（包括空格、换行、制表符），保留有效字符
        StringBuilder cleanStr = new StringBuilder();
        for (char c : base64Str.toCharArray()) {
            // 有效字符：标准/URL字符、填充符=
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '+' || c == '/' || c == '-' || c == '_' || c == '=') {
                cleanStr.append(c);
            }
        }

        int cleanLength = cleanStr.length();
        // 计算填充符数量（最多2个）
        int paddingCount = 0;
        if (cleanLength > 0 && cleanStr.charAt(cleanLength - 1) == '=') {
            paddingCount++;
            if (cleanLength > 1 && cleanStr.charAt(cleanLength - 2) == '=') {
                paddingCount++;
            }
        }

        // 计算输出字节数：(有效字符数 - 填充数) * 6 / 8
        int outputLength = (cleanLength * 6 - paddingCount * 6) / 8;
        byte[] result = new byte[outputLength];
        int resultIndex = 0;

        int i = 0;
        while (i < cleanLength) {
            // 取4个字符为一组（不足4个时补0）
            int c1 = getCharValue(cleanStr.charAt(i++));
            int c2 = (i < cleanLength) ? getCharValue(cleanStr.charAt(i++)) : 0;
            int c3 = (i < cleanLength) ? getCharValue(cleanStr.charAt(i++)) : 0;
            int c4 = (i < cleanLength) ? getCharValue(cleanStr.charAt(i++)) : 0;

            // 拼接4个6位块为24位
            int combined = (c1 << 18) | (c2 << 12) | (c3 << 6) | c4;

            // 拆分为3个字节（根据填充数决定实际取几个）
            if (resultIndex < outputLength) {
                result[resultIndex++] = (byte) ((combined >> 16) & 0xFF);
            }
            if (resultIndex < outputLength) {
                result[resultIndex++] = (byte) ((combined >> 8) & 0xFF);
            }
            if (resultIndex < outputLength) {
                result[resultIndex++] = (byte) (combined & 0xFF);
            }
        }

        return result;
    }

    /*
    以下为简单的get/set方法（涉及个性化处理的请写在本行以上）
     */
    public Base64Mode getMode() {
        return mode;
    }

    public void setMode(Base64Mode mode) {
        this.mode = mode;
    }
}

package com.simpury.byteplayer.coder;

import com.simpury.byteplayer.constants.HexMode;
import com.simpury.byteplayer.interfaces.ByteCoder;

import java.nio.charset.StandardCharsets;

public class HexCoder implements ByteCoder {

    private HexMode mode = HexMode.UPPER_HEX;

    public HexCoder() {
    }

    public HexCoder(HexMode mode) {
        this.mode = mode;
    }

    protected static final byte[] lowerHexTable =
            {
                    (byte) '0', (byte) '1', (byte) '2', (byte) '3', (byte) '4', (byte) '5', (byte) '6', (byte) '7',
                    (byte) '8', (byte) '9', (byte) 'a', (byte) 'b', (byte) 'c', (byte) 'd', (byte) 'e', (byte) 'f'
            };
    protected static final byte[] upperHexTable =
            {
                    (byte) '0', (byte) '1', (byte) '2', (byte) '3', (byte) '4', (byte) '5', (byte) '6', (byte) '7',
                    (byte) '8', (byte) '9', (byte) 'A', (byte) 'B', (byte) 'C', (byte) 'D', (byte) 'E', (byte) 'F'
            };

    protected static final byte[] asciiTable =
            {
                    (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0x00, (byte) 0x01, (byte) 0x02, (byte) 0x03, (byte) 0x04, (byte) 0x05, (byte) 0x06, (byte) 0x07,
                    (byte) 0x08, (byte) 0x09, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0x0A, (byte) 0x0B, (byte) 0x0C, (byte) 0x0D, (byte) 0x0E, (byte) 0x0F, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0x0A, (byte) 0x0B, (byte) 0x0C, (byte) 0x0D, (byte) 0x0E, (byte) 0x0F, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF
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
        if (this.mode.equals(HexMode.LOWER_HEX)) {
            System.arraycopy(lowerHexTable, 0, hexTable, 0, 16);
        } else if (this.mode.equals(HexMode.UPPER_HEX)) {
            System.arraycopy(upperHexTable, 0, hexTable, 0, 16);
        } else {
            System.out.println("Error input of 'hexMode'!");
        }

        byte[] hexBuffer = new byte[input.length * 2];
        int tmp;
        int cur = 0;

        for (byte b : input) {
            tmp = (b & 0xF0) >> 4;
            hexBuffer[cur++] = hexTable[tmp];

            tmp = b & 0x0F;
            hexBuffer[cur++] = hexTable[tmp];
        }
        return hexBuffer;
    }

    /**
     * decoder 将字节数据转换为hex显示
     *
     * @param input 原数据
     * @return byteBuffer
     */
    @Override
    public byte[] decode(byte[] input) {
        if (null == input || 0 == input.length) {
            return null;
        }

        byte[] byteBuffer = new byte[input.length / 2];

        for (int cur = 0; cur < input.length; cur += 2) {
            if ((byte) 0xFF == asciiTable[input[cur]] || (byte) 0xFF == asciiTable[input[cur + 1]]) {
                return null;
            }
            byteBuffer[cur / 2] = (byte) (asciiTable[input[cur]] << 4 | asciiTable[input[cur + 1]]);
        }
        return byteBuffer;
    }

    /*
    以下为简单的get/set方法（涉及个性化处理的请写在本行以上）
     */
    public HexMode getMode() {
        return mode;
    }

    public static void main(String[] args) {
        String testStr = "{\"name\":\"张三\"}";
        HexCoder coder = new HexCoder();
        HexCoder coder1 = new HexCoder(HexMode.LOWER_HEX);

        byte[] testBHex = coder.encode(testStr.getBytes(StandardCharsets.UTF_8));
        System.out.println(new String(testBHex));
        System.out.println(new String(coder.decode(testBHex)));
        System.out.println(new String(coder1.decode(testBHex)));


        byte[] testBHex1 = coder1.encode(testStr.getBytes(StandardCharsets.UTF_8));
        System.out.println(new String(testBHex1));
        System.out.println(new String(coder1.decode(testBHex1)));
        System.out.println(new String(coder.decode(testBHex1)));

        System.out.println(new String(coder1.decode("7b226e616d65223a22E5bca0e4b889227D".getBytes())));
        System.out.println(new String(coder.decode("7b226e616d65223a22E5bca0e4b889227D".getBytes())));
    }
}

package com.simpury.cryptoplayer;

import com.simpury.Algorithm.Digest.SHAUtil;
import com.simpury.Algorithm.Digest.SM3Util;
import com.simpury.DataUtils.DataUtilConst;
import com.simpury.DataUtils.HexUtil;

import java.util.*;

public class SignBlock {
    public static byte[] genByteSignBlock(Map<String, String> rawData, Set<String> ignoredKey,
                                          String digestMethod, Set<String> digestFld,
                                          char joinChar, boolean lastJoin) {
        StringBuilder strBuilder = new StringBuilder();

        // Set<String> keySet = rawData.keySet();
        // 去除key值
        Iterator<String> keyItor = rawData.keySet().iterator();
        ArrayList<String> signKey = new ArrayList<>();
        while (keyItor.hasNext()) {
            String key = keyItor.next();
            if (ignoredKey.contains(key)) {
                continue;
            }
            signKey.add(key);
        }
        // 对key值进行排序
        Collections.sort(signKey);
        // 获取加密算法
//        String signMethod = "";
//        if(rawData.containsKey("signMethod")) {
//            signMethod = rawData.get("signMethod").toString();
//        }

        for (String key : signKey) {
            String val = rawData.get(key).toString();
            if (digestFld.contains(key)) {
                System.out.println("USE " + digestMethod + " calculate " + key);
                byte[] digestRes = null;
                try {
                    if (digestMethod.equals("SM3")) {
                        digestRes = SM3Util.digest(val.getBytes());  //国密采用sm3处理照片
                    }
                    else if (digestMethod.equals("SHA256")){
                        digestRes = SHAUtil.encodeSHA256(val.getBytes());
                    }
                    else {
                        throw new Exception("Error input of digest method!");
                    }
                } catch (Exception e) {
                    e.printStackTrace();
                }
                val = new String(HexUtil.encoder(digestRes, DataUtilConst.UPPER_HEX));
            }
            strBuilder.append(String.format("%s=%s%c", key, val, joinChar));
        }
        if (!lastJoin) {
            strBuilder.deleteCharAt(strBuilder.length()-1);
        }
        System.out.println("signature block:" + strBuilder.toString());
        return strBuilder.toString().getBytes();
    }
}

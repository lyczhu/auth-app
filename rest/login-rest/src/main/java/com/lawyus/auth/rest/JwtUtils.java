package com.lawyus.auth.rest;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.text.ParseException;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

@Component
public class JwtUtils {
    @Value("${jwt.secret:mySecretKeyForUserCenterSystemWhichIsVerySecureAndLongEnough}")
    private String secret;

    @Value("${jwt.expiration:3600}")
    private Long expiration;

    /**
     * 生成JWT令牌
     * @param claims 声明映射
     * @return 生成的JWT令牌
     * @throws JOSEException 如果JWT生成过程中发生错误
     */
    public String generateToken(Map<String, Object> claims) throws JOSEException {
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                .issueTime(new Date())
                .expirationTime(new Date(System.currentTimeMillis() + expiration * 1000L));

        claims.forEach(builder::claim);
        JWTClaimsSet claimsSet = builder.build();

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256)
                .type(JOSEObjectType.JWT)
                .build();

        SignedJWT signedJWT = new SignedJWT(header, claimsSet);

        SecretKey key = new SecretKeySpec(secret.getBytes(), "HmacSHA256");
        JWSSigner signer = new MACSigner(key.getEncoded());
        signedJWT.sign(signer);

        return signedJWT.serialize();
    }

    /**
     * 检查JWT令牌是否有效
     * @param token JWT令牌
     * @return 令牌是否有效
     */
    public boolean validateToken(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);

            // 创建验证器
            SecretKey key = new SecretKeySpec(secret.getBytes(), "HmacSHA256");
            JWSVerifier verifier = new MACVerifier(key.getEncoded());

            // 验证签名和有效期
            boolean verified = signedJWT.verify(verifier);
            boolean expired = signedJWT.getJWTClaimsSet().getExpirationTime().before(new Date());

            return verified && !expired;
        } catch (ParseException | JOSEException e) {
            return false;
        }
    }

    /**
     * 从JWT令牌中提取用户名
     * @param token JWT令牌
     * @return 用户名
     */
    public String getUsername(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            return signedJWT.getJWTClaimsSet().getStringClaim("username");
        } catch (ParseException e) {
            return null;
        }
    }

    /**
     * 从JWT令牌中提取所有声明
     * @param token JWT令牌
     * @return 声明映射
     */
    public Map<String, Object> getClaimsFromToken(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            return signedJWT.getJWTClaimsSet().getClaims();
        } catch (ParseException e) {
            return new HashMap<>();
        }
    }

    /**
     * 刷新JWT令牌
     * @param token 原始令牌
     * @return 新的JWT令牌
     * @throws JOSEException 如果JWT刷新过程中发生错误
     */
    public String refreshToken(String token) throws JOSEException {
        Map<String, Object> claims = getClaimsFromToken(token);
        claims.remove("exp");
        claims.remove("iat");
        return generateToken(claims);
    }
}

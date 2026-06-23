package com.example.bai1;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

import java.security.Key;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

public class SecureTokenService {

    // LẤY KHÓA TỪ BIẾN MÔI TRƯỜNG: Không bao giờ hardcode trong source code.
    // Nếu biến môi trường không được set, ở đây dùng một fallback an toàn (>32 bytes) để code chạy được.
    // Thực tế: Nên ném Exception (VD: throw new IllegalStateException) nếu không tìm thấy biến môi trường.
    private static final String SECRET_FROM_ENV = System.getenv("JWT_SECRET_KEY");
    private static final String JWT_SECRET_KEY = (SECRET_FROM_ENV != null && !SECRET_FROM_ENV.isEmpty()) 
                                                 ? SECRET_FROM_ENV 
                                                 : "ThisIsAVerySecureKeyThatIsAtLeast32BytesLong!";
    
    // ĐỔI THỜI GIAN SỐNG: Rút ngắn xuống còn 15 phút
    private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;

    private Key getSigningKey() {
        return Keys.hmacShaKeyFor(JWT_SECRET_KEY.getBytes());
    }

    public String generateAccessToken(String username) {
        Instant now = Instant.now();
        Instant expiry = now.plus(ACCESS_TOKEN_EXPIRATION_MINUTES, ChronoUnit.MINUTES);
        
        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(expiry))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    // Hàm phụ trợ: Tạo token hết hạn nhanh để test logic Hết Hạn (Expiration) mà không phải đợi 15 phút
    public String generateShortLivedToken(String username, long millis) {
        Instant now = Instant.now();
        Instant expiry = now.plusMillis(millis);
        
        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(expiry))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder().setSigningKey(getSigningKey()).build().parseClaimsJws(token);
            return true;
        } catch (Exception e) {
            // Sẽ in ra lỗi cụ thể như "SignatureException" (sai chữ ký) hoặc "ExpiredJwtException" (hết hạn)
            System.out.println("Token validation failed: " + e.getMessage());
            return false;
        }
    }

    public static void main(String[] args) throws InterruptedException {
        SecureTokenService service = new SecureTokenService();
        String username = "testUser";

        System.out.println("=================================================");
        System.out.println("1. KIỂM TRA TOKEN HỢP LỆ (Thời hạn 15 phút)");
        System.out.println("=================================================");
        String validToken = service.generateAccessToken(username);
        System.out.println("Valid Token generated: " + validToken);
        System.out.println("-> Validation result: " + service.validateToken(validToken) + "\n");


        System.out.println("=================================================");
        System.out.println("2. MÔ PHỎNG KẺ TẤN CÔNG (Giả mạo quyền Admin)");
        System.out.println("=================================================");
        // Kẻ tấn công cố tình tạo token giả nhưng không biết Secret Key thật (vì đã giấu vào biến môi trường)
        String badSecretKey = "AnAttackerGuessedKeyThatIsDifferentButAlso32BytesLong!"; 
        Key attackerKey = Keys.hmacShaKeyFor(badSecretKey.getBytes());
        String forgedToken = Jwts.builder()
                .setSubject("admin") // Muốn chiếm quyền admin
                .setIssuedAt(new Date())
                .setExpiration(Date.from(Instant.now().plus(15, ChronoUnit.MINUTES)))
                .signWith(attackerKey, SignatureAlgorithm.HS256)
                .compact();
        
        System.out.println("Attacker forged token: " + forgedToken);
        System.out.println("-> Validation result: " + service.validateToken(forgedToken) + "\n");


        System.out.println("=================================================");
        System.out.println("3. MÔ PHỎNG TOKEN HẾT HẠN");
        System.out.println("=================================================");
        // Tạo token cấu hình chỉ sống được 2 giây (mô phỏng tương đương trôi qua 15 phút thực tế)
        System.out.println("Tạo một token sẽ hết hạn sau 2 giây...");
        String shortLivedToken = service.generateShortLivedToken(username, 2000);
        
        System.out.println("-> Validation ngay lập tức: " + service.validateToken(shortLivedToken));
        
        System.out.println("Đang chờ 3 giây để token hết hạn...");
        Thread.sleep(3000); 
        
        System.out.println("-> Validation sau khi chờ: " + service.validateToken(shortLivedToken));
    }
}

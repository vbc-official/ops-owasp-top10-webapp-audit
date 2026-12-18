---
name: ops-owasp-top10-webapp-audit
description: >-
  Kích hoạt khi: Ứng dụng chuẩn bị nghiệm thu Go-Live hoặc tích hợp thanh toán, cần rà soát lỗ hổng bảo mật trước khi mở công khai. Thực hiện rà soát và đánh giá lỗ hổng bảo mật ứng dụng Web và REST/GraphQL API theo chuẩn OWASP Top 10 (2021) kết hợp OWASP API Security Top 10: kiểm tra phân quyền (IDOR/BOLA), tiêm nhiễm (SQLi/XSS), cấu hình sai và lộ thông tin nhạy cảm. Đầu ra: Bảng kiểm toán đối chiếu đủ 10 nhóm OWASP Top 10 cho ứng dụng mục tiêu.
---

# Kiểm toán bảo mật ứng dụng Web/API theo danh mục OWASP Top 10

> **Nhóm chuyên môn:** Hạ tầng Cloud, VPS, DevOps & SecOps | **Repository:** `vbc-official/ops-owasp-top10-webapp-audit`

## 1. Khi nào kích hoạt
- Ứng dụng chuẩn bị nghiệm thu Go-Live hoặc tích hợp thanh toán, cần rà soát lỗ hổng bảo mật trước khi mở công khai.
- Đội phát triển cần đánh giá lại mã nguồn và API sau khi phát hiện dấu hiệu truy cập trái phép hoặc rò rỉ dữ liệu.
- Cần lập báo cáo đánh giá an toàn thông tin định kỳ theo yêu cầu của khách hàng doanh nghiệp hoặc đối tác.

## 2. Căn cứ pháp lý & Chuẩn nghiệp vụ
- OWASP Top 10:2021 (A01 Broken Access Control đến A10 SSRF) và OWASP API Security Top 10:2023.
- OWASP ASVS (Application Security Verification Standard) cấp độ Level 1/Level 2.
- Luật An toàn thông tin mạng, Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 & Nghị định 356/2025/NĐ-CP (trách nhiệm bảo vệ dữ liệu người dùng).

## 3. Dữ liệu đầu vào cần thu thập
| Thông tin cần có | Mô tả & Yêu cầu cụ thể |
| :--- | :--- |
| **Phạm vi kiểm toán (Scope)** | URL môi trường Staging/Test, danh sách API endpoints (OpenAPI/Swagger/Postman) và các vai trò người dùng (Admin, User, Guest). |
| **Quyền truy cập mã nguồn (White-box/Grey-box)** | Kho lưu trữ Git để kết hợp rà soát code tĩnh (SAST) và kiểm thử động (DAST). |
| **Tài khoản thử nghiệm đa vai trò** | Tối thiểu 2 tài khoản User thông thường khác nhau để kiểm tra chéo IDOR/BOLA và 1 tài khoản Admin. |
| **Thỏa thuận giới hạn kiểm thử** | Chỉ thực hiện trên môi trường Staging hoặc khung giờ được phép, không chạy tool quét gây DoS Production. |

## 4. Quy trình thực hiện từng bước
### Bước 1: Kiểm tra A01 Broken Access Control & API BOLA/IDOR
  - Thử dùng token của User A gọi các API xem/sửa/xóa tài nguyên của User B bằng cách thay đổi ID hoặc UUID trong URL/Body.
  - Kiểm tra leo thang đặc quyền (Privilege Escalation): dùng token User thường gọi các endpoint /admin/* hoặc gửi thêm trường role: 'admin' vào payload (Mass Assignment).

### Bước 2: Kiểm tra A02 Cryptographic Failures & A07 Authentication
  - Xác minh mật khẩu được băm bằng Argon2id hoặc bcrypt (không dùng MD5/SHA1), JWT dùng thuật toán mạnh (HS256 secret đủ dài hoặc RS256) và có kiểm tra hạn sử dụng (exp).
  - Kiểm tra cookie phiên đăng nhập có đủ cờ HttpOnly, Secure, SameSite; xác minh API đăng nhập/OTP có giới hạn số lần thử.

### Bước 3: Kiểm tra A03 Injection (SQLi, NoSQLi, XSS, Command Injection)
  - Rà soát toàn bộ truy vấn DB trong mã nguồn xem có dùng Parameterized Query / ORM chuẩn hay nối chuỗi trực tiếp; kiểm tra lỗ hổng NoSQL injection ($ne, $gt).
  - Kiểm thử đầu vào hiển thị ra HTML/PDF/Email để phát hiện Stored/Reflected XSS và kiểm tra các hàm gọi shell hệ thống (exec, spawn).

### Bước 4: Kiểm tra A05 Security Misconfiguration, A06 Vulnerable Components & A10 SSRF
  - Kiểm tra CORS (không để Access-Control-Allow-Origin: * đi kèm Allow-Credentials: true), tắt chế độ debug/stack trace trên Production, kiểm tra file .env/.git bị lộ.
  - Rà soát các tính năng tải ảnh từ URL, webhook, xuất PDF từ HTML xem có thể bị lợi dụng quét mạng nội bộ / metadata cloud (169.254.169.254 - SSRF) hay không.

### Bước 5: Tổng hợp báo cáo lỗ hổng theo mức độ rủi ro và hướng dẫn vá lỗi
  - Phân loại từng phát hiện theo mức độ Critical / High / Medium / Low kèm bằng chứng tái hiện (Request/Response) và vị trí file code.
  - Đề xuất phương án khắc phục cụ thể cho từng lỗi và lập lịch kiểm thử lại (Retest) sau khi đội dev vá xong.

## 5. Công thức & Quy tắc kiểm soát
- Nguyên tắc Kiểm tra phân quyền: Mọi endpoint không công khai bắt buộc phải kiểm tra đồng thời Authentication (bạn là ai) và Authorization (bạn có quyền sở hữu bản ghi này không).
- Không bao giờ tin tưởng dữ liệu từ phía client (kể cả giá tiền, vai trò, user_id trong body); luôn lấy user_id từ session/JWT đã xác thực ở server.
- Chỉ thực hiện quét tự động (OWASP ZAP, Nuclei) trên môi trường Staging hoặc khi có sự đồng ý bằng văn bản.

## 6. Lỗi thường gặp & Checklist nghiệm thu
### Lỗi thực tế cần tránh
- [!] Chỉ kiểm tra bảo mật ở giao diện Frontend (ẩn nút bấm Admin) mà quên kiểm tra phân quyền ở tầng API Backend.
- [!] Chống SQL Injection ở hầu hết API nhưng lại sót chức năng sắp xếp/tìm kiếm động (ORDER BY $sortField) nối chuỗi trực tiếp.
- [!] Trả về toàn bộ object User (gồm cả passwordHash, otpSecret, internalNotes) trong API response.

### Checklist đầu ra bắt buộc
- [ ] Bảng kiểm toán đối chiếu đủ 10 nhóm OWASP Top 10 cho ứng dụng mục tiêu.
- [ ] Danh sách lỗ hổng phát hiện kèm mức độ nghiêm trọng, cách tái hiện và giải pháp sửa code.
- [ ] Xác nhận không còn lỗi Critical/High (đặc biệt IDOR, SQLi, lộ secrets, thiếu auth).
- [ ] Báo cáo kiểm thử lại (Retest) sau khi đội phát triển hoàn tất bản vá.

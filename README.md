# Kiểm toán bảo mật ứng dụng Web/API theo danh mục OWASP Top 10

> **Nhóm chuyên môn:** Hạ tầng Cloud, VPS, DevOps & SecOps | **Kho độc lập:** `vbc-official/ops-owasp-top10-webapp-audit` | **Giấy phép:** MIT

Thực hiện rà soát và đánh giá lỗ hổng bảo mật ứng dụng Web và REST/GraphQL API theo chuẩn OWASP Top 10 (2021) kết hợp OWASP API Security Top 10: kiểm tra phân quyền (IDOR/BOLA), tiêm nhiễm (SQLi/XSS), cấu hình sai và lộ thông tin nhạy cảm.

---

## 1. Chức năng cốt lõi của Skill

Skill này giúp AI Agent và người dùng thực hiện trọn vẹn nghiệp vụ **Kiểm toán bảo mật ứng dụng Web/API theo danh mục OWASP Top 10** theo quy trình chuẩn hóa:
1. **Kiểm tra & thu thập đủ đầu vào bắt buộc:** Tự động rà soát 4 trường dữ liệu đầu vào trước khi xử lý.
2. **Thực thi theo quy trình 5 bước chuẩn:** Dẫn dắt từng bước từ phân tích điều kiện, áp dụng căn cứ pháp lý đến hoàn thiện hồ sơ/kết quả đầu ra.
3. **Kiểm soát rủi ro & nghiệm thu:** Áp dụng các quy tắc kiểm soát bắt buộc, cảnh báo lỗi thường gặp và xuất checklist nghiệm thu 4 điểm.

## 2. Khi nào kích hoạt & Câu lệnh gọi mẫu

- Ứng dụng chuẩn bị nghiệm thu Go-Live hoặc tích hợp thanh toán, cần rà soát lỗ hổng bảo mật trước khi mở công khai.
- Đội phát triển cần đánh giá lại mã nguồn và API sau khi phát hiện dấu hiệu truy cập trái phép hoặc rò rỉ dữ liệu.
- Cần lập báo cáo đánh giá an toàn thông tin định kỳ theo yêu cầu của khách hàng doanh nghiệp hoặc đối tác.

**Ví dụ câu lệnh gọi AI Agent (Prompt mẫu):**
- *"Áp dụng skill `ops-owasp-top10-webapp-audit` để thực hiện: Kiểm toán bảo mật ứng dụng Web/API theo danh mục OWASP Top 10."*
- *"Kiểm tra dữ liệu đầu vào và lập checklist nghiệm thu cho nghiệp vụ Kiểm toán bảo mật ứng dụng Web/API theo danh mục OWASP Top 10."*
- *"Hướng dẫn chi tiết từng bước và cảnh báo lỗi thường gặp khi làm Kiểm toán bảo mật ứng dụng Web/API theo danh mục OWASP Top 10."*

## 3. Căn cứ pháp lý & Chuẩn nghiệp vụ

- OWASP Top 10:2021 (A01 Broken Access Control đến A10 SSRF) và OWASP API Security Top 10:2023.
- OWASP ASVS (Application Security Verification Standard) cấp độ Level 1/Level 2.
- Luật An toàn thông tin mạng, Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 & Nghị định 356/2025/NĐ-CP (trách nhiệm bảo vệ dữ liệu người dùng).

## 4. Dữ liệu đầu vào cần chuẩn bị

| Trường dữ liệu | Mô tả & Yêu cầu cụ thể |
| :--- | :--- |
| **Phạm vi kiểm toán (Scope)** | URL môi trường Staging/Test, danh sách API endpoints (OpenAPI/Swagger/Postman) và các vai trò người dùng (Admin, User, Guest). |
| **Quyền truy cập mã nguồn (White-box/Grey-box)** | Kho lưu trữ Git để kết hợp rà soát code tĩnh (SAST) và kiểm thử động (DAST). |
| **Tài khoản thử nghiệm đa vai trò** | Tối thiểu 2 tài khoản User thông thường khác nhau để kiểm tra chéo IDOR/BOLA và 1 tài khoản Admin. |
| **Thỏa thuận giới hạn kiểm thử** | Chỉ thực hiện trên môi trường Staging hoặc khung giờ được phép, không chạy tool quét gây DoS Production. |

**Mẫu JSON đầu vào (`input.json`):**
```json
{
  "Phạm vi kiểm toán (Scope)": "<URL môi trường Staging/Test, danh sách API endpo>",
  "Quyền truy cập mã nguồn (White-box/Grey-box)": "<Kho lưu trữ Git để kết hợp rà soát code tĩnh (SA>",
  "Tài khoản thử nghiệm đa vai trò": "<Tối thiểu 2 tài khoản User thông thường khác nha>",
  "Thỏa thuận giới hạn kiểm thử": "<Chỉ thực hiện trên môi trường Staging hoặc khung>"
}
```

## 5. Quy trình thực hiện chi tiết từng bước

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

## 6. Công thức, Định mức & Quy tắc kiểm soát

- Nguyên tắc Kiểm tra phân quyền: Mọi endpoint không công khai bắt buộc phải kiểm tra đồng thời Authentication (bạn là ai) và Authorization (bạn có quyền sở hữu bản ghi này không).
- Không bao giờ tin tưởng dữ liệu từ phía client (kể cả giá tiền, vai trò, user_id trong body); luôn lấy user_id từ session/JWT đã xác thực ở server.
- Chỉ thực hiện quét tự động (OWASP ZAP, Nuclei) trên môi trường Staging hoặc khi có sự đồng ý bằng văn bản.

## 7. Lỗi thường gặp & Checklist nghiệm thu

### Lỗi thực tế cần tránh
- [!] Chỉ kiểm tra bảo mật ở giao diện Frontend (ẩn nút bấm Admin) mà quên kiểm tra phân quyền ở tầng API Backend.
- [!] Chống SQL Injection ở hầu hết API nhưng lại sót chức năng sắp xếp/tìm kiếm động (ORDER BY $sortField) nối chuỗi trực tiếp.
- [!] Trả về toàn bộ object User (gồm cả passwordHash, otpSecret, internalNotes) trong API response.

### Checklist đầu ra bắt buộc
- [ ] Bảng kiểm toán đối chiếu đủ 10 nhóm OWASP Top 10 cho ứng dụng mục tiêu.
- [ ] Danh sách lỗ hổng phát hiện kèm mức độ nghiêm trọng, cách tái hiện và giải pháp sửa code.
- [ ] Xác nhận không còn lỗi Critical/High (đặc biệt IDOR, SQLi, lộ secrets, thiếu auth).
- [ ] Báo cáo kiểm thử lại (Retest) sau khi đội phát triển hoàn tất bản vá.

## 8. Hướng dẫn Cài đặt & Cấu trúc Kho

### Cài đặt trực tiếp vào dự án / công cụ AI
```bash
git clone https://github.com/vbc-official/ops-owasp-top10-webapp-audit.git
```

- **Antigravity Plugin:** chép thư mục này vào `%USERPROFILE%\.gemini\config\plugins\ops-owasp-top10-webapp-audit` (Windows) hoặc `~/.gemini/config/plugins/ops-owasp-top10-webapp-audit` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** chép `skills/ops-owasp-top10-webapp-audit/` vào `.agents/skills/ops-owasp-top10-webapp-audit` hoặc `.claude/skills/ops-owasp-top10-webapp-audit`.

### Cấu trúc tệp trong Repository
```text
ops-owasp-top10-webapp-audit/
├── SKILL.md                              # Hướng dẫn chuẩn cho AI Agent (YAML + 6 mục)
├── skills/ops-owasp-top10-webapp-audit/SKILL.md         # Bản tương thích Plugin/Agents
├── plugin.json                           # Metadata Antigravity Plugin
├── README.md                             # Tài liệu hướng dẫn đầy đủ
└── assets/icon.svg
```

## Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).

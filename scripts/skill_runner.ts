import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
  "id": "435",
  "slug": "ops-owasp-top10-webapp-audit",
  "title": "Kiểm toán bảo mật ứng dụng Web/API theo danh mục OWASP Top 10",
  "description": "Thực hiện rà soát và đánh giá lỗ hổng bảo mật ứng dụng Web và REST/GraphQL API theo chuẩn OWASP Top 10 (2021) kết hợp OWASP API Security Top 10: kiểm tra phân quyền (IDOR/BOLA), tiêm nhiễm (SQLi/XSS), cấu hình sai và lộ thông tin nhạy cảm.",
  "category": "Hạ tầng Cloud, VPS, DevOps & SecOps",
  "language": "vi",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Phạm vi kiểm toán (Scope)",
      "detail": "URL môi trường Staging/Test, danh sách API endpoints (OpenAPI/Swagger/Postman) và các vai trò người dùng (Admin, User, Guest)."
    },
    {
      "field": "Quyền truy cập mã nguồn (White-box/Grey-box)",
      "detail": "Kho lưu trữ Git để kết hợp rà soát code tĩnh (SAST) và kiểm thử động (DAST)."
    },
    {
      "field": "Tài khoản thử nghiệm đa vai trò",
      "detail": "Tối thiểu 2 tài khoản User thông thường khác nhau để kiểm tra chéo IDOR/BOLA và 1 tài khoản Admin."
    },
    {
      "field": "Thỏa thuận giới hạn kiểm thử",
      "detail": "Chỉ thực hiện trên môi trường Staging hoặc khung giờ được phép, không chạy tool quét gây DoS Production."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Kiểm tra A01 Broken Access Control & API BOLA/IDOR",
      "actions": [
        "Thử dùng token của User A gọi các API xem/sửa/xóa tài nguyên của User B bằng cách thay đổi ID hoặc UUID trong URL/Body.",
        "Kiểm tra leo thang đặc quyền (Privilege Escalation): dùng token User thường gọi các endpoint /admin/* hoặc gửi thêm trường role: 'admin' vào payload (Mass Assignment)."
      ]
    },
    {
      "stepTitle": "Kiểm tra A02 Cryptographic Failures & A07 Authentication",
      "actions": [
        "Xác minh mật khẩu được băm bằng Argon2id hoặc bcrypt (không dùng MD5/SHA1), JWT dùng thuật toán mạnh (HS256 secret đủ dài hoặc RS256) và có kiểm tra hạn sử dụng (exp).",
        "Kiểm tra cookie phiên đăng nhập có đủ cờ HttpOnly, Secure, SameSite; xác minh API đăng nhập/OTP có giới hạn số lần thử."
      ]
    },
    {
      "stepTitle": "Kiểm tra A03 Injection (SQLi, NoSQLi, XSS, Command Injection)",
      "actions": [
        "Rà soát toàn bộ truy vấn DB trong mã nguồn xem có dùng Parameterized Query / ORM chuẩn hay nối chuỗi trực tiếp; kiểm tra lỗ hổng NoSQL injection ($ne, $gt).",
        "Kiểm thử đầu vào hiển thị ra HTML/PDF/Email để phát hiện Stored/Reflected XSS và kiểm tra các hàm gọi shell hệ thống (exec, spawn)."
      ]
    },
    {
      "stepTitle": "Kiểm tra A05 Security Misconfiguration, A06 Vulnerable Components & A10 SSRF",
      "actions": [
        "Kiểm tra CORS (không để Access-Control-Allow-Origin: * đi kèm Allow-Credentials: true), tắt chế độ debug/stack trace trên Production, kiểm tra file .env/.git bị lộ.",
        "Rà soát các tính năng tải ảnh từ URL, webhook, xuất PDF từ HTML xem có thể bị lợi dụng quét mạng nội bộ / metadata cloud (169.254.169.254 - SSRF) hay không."
      ]
    },
    {
      "stepTitle": "Tổng hợp báo cáo lỗ hổng theo mức độ rủi ro và hướng dẫn vá lỗi",
      "actions": [
        "Phân loại từng phát hiện theo mức độ Critical / High / Medium / Low kèm bằng chứng tái hiện (Request/Response) và vị trí file code.",
        "Đề xuất phương án khắc phục cụ thể cho từng lỗi và lập lịch kiểm thử lại (Retest) sau khi đội dev vá xong."
      ]
    }
  ],
  "rules": [
    "Nguyên tắc Kiểm tra phân quyền: Mọi endpoint không công khai bắt buộc phải kiểm tra đồng thời Authentication (bạn là ai) và Authorization (bạn có quyền sở hữu bản ghi này không).",
    "Không bao giờ tin tưởng dữ liệu từ phía client (kể cả giá tiền, vai trò, user_id trong body); luôn lấy user_id từ session/JWT đã xác thực ở server.",
    "Chỉ thực hiện quét tự động (OWASP ZAP, Nuclei) trên môi trường Staging hoặc khi có sự đồng ý bằng văn bản."
  ],
  "pitfalls": [
    "Chỉ kiểm tra bảo mật ở giao diện Frontend (ẩn nút bấm Admin) mà quên kiểm tra phân quyền ở tầng API Backend.",
    "Chống SQL Injection ở hầu hết API nhưng lại sót chức năng sắp xếp/tìm kiếm động (ORDER BY $sortField) nối chuỗi trực tiếp.",
    "Trả về toàn bộ object User (gồm cả passwordHash, otpSecret, internalNotes) trong API response."
  ],
  "checklist": [
    "Bảng kiểm toán đối chiếu đủ 10 nhóm OWASP Top 10 cho ứng dụng mục tiêu.",
    "Danh sách lỗ hổng phát hiện kèm mức độ nghiêm trọng, cách tái hiện và giải pháp sửa code.",
    "Xác nhận không còn lỗi Critical/High (đặc biệt IDOR, SQLi, lộ secrets, thiếu auth).",
    "Báo cáo kiểm thử lại (Retest) sau khi đội phát triển hoàn tất bản vá."
  ]
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}

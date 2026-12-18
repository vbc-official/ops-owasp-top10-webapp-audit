<#
.SYNOPSIS
PowerShell runner for standalone skill repository ops-owasp-top10-webapp-audit.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal', 'Playbook')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/ops-owasp-top10-webapp-audit'
)

$ErrorActionPreference = 'Stop'
$SkillId = '435'
$SkillSlug = 'ops-owasp-top10-webapp-audit'
$RepoUrl = 'https://github.com/vbc-official/ops-owasp-top10-webapp-audit.git'

$RequiredInputs = @(
    @{ Field = 'Phạm vi kiểm toán (Scope)'; Detail = 'URL môi trường Staging/Test, danh sách API endpoints (OpenAPI/Swagger/Postman) và các vai trò người dùng (Admin, User, Guest).' },
    @{ Field = 'Quyền truy cập mã nguồn (White-box/Grey-box)'; Detail = 'Kho lưu trữ Git để kết hợp rà soát code tĩnh (SAST) và kiểm thử động (DAST).' },
    @{ Field = 'Tài khoản thử nghiệm đa vai trò'; Detail = 'Tối thiểu 2 tài khoản User thông thường khác nhau để kiểm tra chéo IDOR/BOLA và 1 tài khoản Admin.' },
    @{ Field = 'Thỏa thuận giới hạn kiểm thử'; Detail = 'Chỉ thực hiện trên môi trường Staging hoặc khung giờ được phép, không chạy tool quét gây DoS Production.' }
)
$Checklist = @(
    'Bảng kiểm toán đối chiếu đủ 10 nhóm OWASP Top 10 cho ứng dụng mục tiêu.',
    'Danh sách lỗ hổng phát hiện kèm mức độ nghiêm trọng, cách tái hiện và giải pháp sửa code.',
    'Xác nhận không còn lỗi Critical/High (đặc biệt IDOR, SQLi, lộ secrets, thiếu auth).',
    'Báo cáo kiểm thử lại (Retest) sau khi đội phát triển hoàn tất bản vá.'
)

$WorkflowSteps = @(
    @{ Step = 'Kiểm tra A01 Broken Access Control & API BOLA/IDOR'; Actions = @('Thử dùng token của User A gọi các API xem/sửa/xóa tài nguyên của User B bằng cách thay đổi ID hoặc UUID trong URL/Body.', 'Kiểm tra leo thang đặc quyền (Privilege Escalation): dùng token User thường gọi các endpoint /admin/* hoặc gửi thêm trường role: ''admin'' vào payload (Mass Assignment).') },
    @{ Step = 'Kiểm tra A02 Cryptographic Failures & A07 Authentication'; Actions = @('Xác minh mật khẩu được băm bằng Argon2id hoặc bcrypt (không dùng MD5/SHA1), JWT dùng thuật toán mạnh (HS256 secret đủ dài hoặc RS256) và có kiểm tra hạn sử dụng (exp).', 'Kiểm tra cookie phiên đăng nhập có đủ cờ HttpOnly, Secure, SameSite; xác minh API đăng nhập/OTP có giới hạn số lần thử.') },
    @{ Step = 'Kiểm tra A03 Injection (SQLi, NoSQLi, XSS, Command Injection)'; Actions = @('Rà soát toàn bộ truy vấn DB trong mã nguồn xem có dùng Parameterized Query / ORM chuẩn hay nối chuỗi trực tiếp; kiểm tra lỗ hổng NoSQL injection ($ne, $gt).', 'Kiểm thử đầu vào hiển thị ra HTML/PDF/Email để phát hiện Stored/Reflected XSS và kiểm tra các hàm gọi shell hệ thống (exec, spawn).') },
    @{ Step = 'Kiểm tra A05 Security Misconfiguration, A06 Vulnerable Components & A10 SSRF'; Actions = @('Kiểm tra CORS (không để Access-Control-Allow-Origin: * đi kèm Allow-Credentials: true), tắt chế độ debug/stack trace trên Production, kiểm tra file .env/.git bị lộ.', 'Rà soát các tính năng tải ảnh từ URL, webhook, xuất PDF từ HTML xem có thể bị lợi dụng quét mạng nội bộ / metadata cloud (169.254.169.254 - SSRF) hay không.') },
    @{ Step = 'Tổng hợp báo cáo lỗ hổng theo mức độ rủi ro và hướng dẫn vá lỗi'; Actions = @('Phân loại từng phát hiện theo mức độ Critical / High / Medium / Low kèm bằng chứng tái hiện (Request/Response) và vị trí file code.', 'Đề xuất phương án khắc phục cụ thể cho từng lỗi và lập lịch kiểm thử lại (Retest) sau khi đội dev vá xong.') }
)
$Rules = @(
    'Nguyên tắc Kiểm tra phân quyền: Mọi endpoint không công khai bắt buộc phải kiểm tra đồng thời Authentication (bạn là ai) và Authorization (bạn có quyền sở hữu bản ghi này không).',
    'Không bao giờ tin tưởng dữ liệu từ phía client (kể cả giá tiền, vai trò, user_id trong body); luôn lấy user_id từ session/JWT đã xác thực ở server.',
    'Chỉ thực hiện quét tự động (OWASP ZAP, Nuclei) trên môi trường Staging hoặc khi có sự đồng ý bằng văn bản.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Kiểm toán bảo mật ứng dụng Web/API theo danh mục OWASP Top 10'
            Category = 'Hạ tầng Cloud, VPS, DevOps & SecOps'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Playbook' {
        Write-Output "Playbook for $SkillSlug ($SkillId)"
        for ($i = 0; $i -lt $WorkflowSteps.Count; $i++) {
            Write-Output ("{0}. {1}" -f ($i + 1), $WorkflowSteps[$i].Step)
            foreach ($act in $WorkflowSteps[$i].Actions) { Write-Output "   - $act" }
        }
        Write-Output "Rules:"
        foreach ($r in $Rules) { Write-Output "  * $r" }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}

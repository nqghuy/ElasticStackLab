# Triển khai và đánh giá năng lực phát hiện sự cố của Elastic SIEM dựa trên framework MITRE ATT&CK

## 1. Giới thiệu

Repository chứa mã nguồn phục vụ khóa luận đánh giá khả năng phát hiện các hành vi thuộc tactic Persistence trên Windows. Hệ thống sử dụng Elastic SIEM để thu thập log và phát hiện hành vi, MITRE ATT&CK để phân loại technique/sub-technique, và Atomic Red Team để thực hiện các bài kiểm thử.

Pipeline Python tự động thực thi Atomic Test qua SSH, ghi nhận thời gian thực thi, thu thập cảnh báo và đối chiếu với từng Atomic Test. Kết quả được dùng để phân tích các trường hợp Prebuilt Rules chưa phát hiện được, bổ sung Custom Rules và tạo báo cáo.

Sau quá trình triển khai, 58 Custom Rules đã được bổ sung, nâng Detection Rate từ 33,3% lên 97,7%, tương ứng từ 71 lên 208 trên 213 Atomic Test. 

Các thành phần chính:

- `src/main.py`, `src/pipeline/`: thực thi kiểm thử và thu thập cảnh báo.
- `src/tests_plan_full.json`: thông tin Atomic Test nằm trong tactic Persistence của Windows, được lấy từ windows-index.md.
- `custom-rules/rules/`: các Custom Rules dạng TOML.
- `src/generate_report.py`: tổng hợp số liệu, biểu đồ và bảng CSV.

## 2. Triển khai hệ thống

**Môi trường thực nghiệm**

| Máy | Hệ điều hành | Cấu hình sử dụng trong khóa luận  |
| --- | --- | --- |
| Máy SIEM | Ubuntu 24.04 | RAM 8 GB, ổ đĩa 60 GB  |
| Máy được giám sát | Windows 10 | RAM 3 GB, ổ đĩa 45 GB |

**Chuẩn bị Elastic SIEM**
Cài đặt và cấu hình Elasticsearch, Kibana, Fleet Server và Elastic Agent theo hướng dẫn chính thức của Elastic: [Install a self-managed Elastic Stack](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/tutorial-self-managed-install). 

Sau khi triển khai, tạo Agent Policy với các integrations **Windows**, **System** và **Elastic Defend**, rồi đăng ký Elastic Agent trên máy Windows. Enable các Prebuilt Rules dành cho Windows. 

**Chuẩn bị máy Windows và kết nối SSH**

- Cài [Sysmon của Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) và sử dụng cấu hình [Sysmon Modular của Olaf Hartong](https://github.com/olafhartong/sysmon-modular).
- Cấu hình Windows Advanced Audit Policy theo [Malware Archaeology](https://www.malwarearchaeology.com/logging).
- Kiểm tra log Windows và Sysmon đã được Elastic Agent thu thập và xuất hiện trong Elasticsearch.
- Cài Atomic Red Team, Invoke-AtomicRedTeam.
- Bật OpenSSH Server trên Windows và thiết lập đăng nhập bằng khóa SSH từ máy chạy pipeline.
- Trong `src/pipeline/atomic_runner.py`, sửa `SSH_TARGET` thành `USER@WINDOWS_IP`.

**Cấu hình pipeline**

Cập nhật `src/config.yaml` tùy theo môi trường:

```yaml
elastic:
  base_url: "https://ELASTICSEARCH_HOST:9200"
  kibana_url: "http://KIBANA_HOST:5601"
  verify_ssl: true
  username: "elastic"
victim:
  hostname: "WINDOWS_IP"
  username: "WINDOWS_USER"
rule_wait:
  poll_interval_sec: 10
  unchanged_limit: 10
```

Tạo `src/.env`, đặt mật khẩu tương ứng

```dotenv
ELASTIC_PASSWORD=YOUR_ELASTIC_PASSWORD
```

## 3. Cách chạy

Sử dụng **Python 3.11 trở lên** do mã nguồn sử dụng `tomllib`.

```bash
cd src
python3 -m venv .venv
source .venv/bin/activate
python -m pip install pyyaml requests urllib3 python-dateutil pandas numpy matplotlib
mkdir -p logs output
```

**Thực thi kiểm thử và thu thập cảnh báo**

```bash
# Chạy toàn bộ Atomic Test
python main.py --plan tests_plan_full.json

# Chạy 1 technique
python main.py --plan tests_plan_full.json -t T1053.005

# Reset file output/results.jsonl trước khi chạy
python main.py --plan tests_plan_full.json --fresh
```

**Tạo báo cáo**

Clone bộ Prebuilt Rules của Elastic Stack tại [Prebuilt Rules](https://github.com/elastic/detection-rules). 

```bash
python generate_report.py
```

Script generate_report.py thực hiện thống kế kết quả, dựa trên tên rule trong cảnh báo để xác định Atomic Test được phát hiện bởi Prebuilt Rules hay Custom Rules. Cuối cùng, script thực hiện xuất báo cáo gồm bảng biểu, hình ảnh vào thư mục atomic_report/
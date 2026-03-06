# Báo cáo: Phân loại tấn công mạng với CIC-IDS 2017

> **Mục tiêu:** Xây dựng mô hình Machine Learning phân loại lưu lượng mạng thành 15 lớp (1 BENIGN + 14 loại tấn công) dựa trên dataset CIC-IDS 2017.

---

## Mục lục

1. [Mô tả Dataset](#1-mô-tả-dataset)
2. [Kết quả phân tích khám phá dữ liệu (EDA)](#2-kết-quả-phân-tích-khám-phá-dữ-liệu-eda)
3. [Pipeline tiền xử lý dữ liệu](#3-pipeline-tiền-xử-lý-dữ-liệu)
4. [Các phương pháp tối ưu đề xuất thêm](#4-các-phương-pháp-tối-ưu-đề-xuất-thêm)
5. [Các mô hình đề xuất để train](#5-các-mô-hình-đề-xuất-để-train)
6. [Metrics đánh giá](#6-metrics-đánh-giá)
7. [Chiến lược thực nghiệm](#7-chiến-lược-thực-nghiệm)
8. [Kết quả thực nghiệm](#8-kết-quả-thực-nghiệm)

---

## 1. Mô tả Dataset

### 1.1 Tổng quan

**CIC-IDS 2017 (Canadian Institute for Cybersecurity – Intrusion Detection System 2017)** là một trong những benchmark dataset phổ biến nhất trong nghiên cứu phát hiện xâm nhập mạng (Network Intrusion Detection System – NIDS).

| Thuộc tính | Giá trị |
|---|---|
| **Nguồn** | Canadian Institute for Cybersecurity, University of New Brunswick |
| **Năm phát hành** | 2017 |
| **Tổng số mẫu** | 2,830,743 |
| **Số features** | 79 (trước xử lý) → 38 (sau xử lý) |
| **Số lớp** | 15 (1 BENIGN + 14 loại tấn công) |
| **Định dạng** | CSV – trích xuất bằng CICFlowMeter |
| **Tổng kích thước** | ~843 MB (8 files) |

### 1.2 Cách dữ liệu được tạo ra

```
Môi trường lab được dựng lên với:
  ├── Máy nạn nhân (victim machines): Windows, Ubuntu, Mac OS X
  ├── Máy tấn công (attack machines): Kali Linux
  └── Router, Switch, Firewall

Giao thức:
  1. Traffic bình thường được mô phỏng trong 5 ngày làm việc
  2. Các kịch bản tấn công được thực hiện vào buổi chiều từng ngày
  3. Toàn bộ traffic được bắt bằng tcpdump → pcap files
  4. CICFlowMeter trích xuất 79 features từ mỗi flow
```

**CICFlowMeter** phân tích từng **network flow** (đặc trưng bởi `src_ip:port → dst_ip:port, protocol`) và tính toán các thống kê như: số gói tin, thời gian giữa các gói (IAT), kích thước gói, flags TCP, v.v.

### 1.3 Cấu trúc file dữ liệu

| File CSV | Ngày | Loại tấn công | Số mẫu |
|---|---|---|---|
| `Monday-WorkingHours.pcap_ISCX.csv` | Thứ 2 | Chỉ BENIGN | 529,918 |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | Thứ 3 | FTP-Patator, SSH-Patator | 445,909 |
| `Wednesday-workingHours.pcap_ISCX.csv` | Thứ 4 | DoS (Hulk, GoldenEye, Slowloris, Slowhttptest), Heartbleed | 692,703 |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | Thứ 5 sáng | Web Attack (Brute Force, XSS, SQL Injection) | 170,366 |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | Thứ 5 chiều | Infiltration | 288,602 |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | Thứ 6 sáng | Bot | 191,033 |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | Thứ 6 chiều | PortScan | 286,467 |
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | Thứ 6 chiều | DDoS | 225,745 |

### 1.4 Danh sách 15 lớp phân loại

| Label | Mô tả kỹ thuật | Số mẫu | Tỷ lệ |
|---|---|---|---|
| **BENIGN** | Lưu lượng mạng bình thường | 2,273,097 | 80.3% |
| **DoS Hulk** | DoS dùng công cụ Hulk – gửi HTTP request đến web server | 231,073 | 8.2% |
| **PortScan** | Quét port để khám phá dịch vụ đang chạy | 158,930 | 5.6% |
| **DDoS** | Distributed Denial of Service – nhiều máy tấn công đồng thời | 128,027 | 4.5% |
| **DoS GoldenEye** | DoS dùng công cụ GoldenEye – HTTP Keep-Alive + NoCache | 10,293 | 0.4% |
| **FTP-Patator** | Brute force đăng nhập FTP | 7,938 | 0.3% |
| **SSH-Patator** | Brute force đăng nhập SSH | 5,897 | 0.2% |
| **DoS slowloris** | DoS giữ nhiều kết nối HTTP mở, gửi header chậm | 5,796 | 0.2% |
| **DoS Slowhttptest** | DoS gửi body HTTP chậm (Slow Read, RUDY) | 5,499 | 0.2% |
| **Bot** | Máy bị nhiễm botnet, thực hiện lệnh từ C&C server | 1,966 | 0.07% |
| **Web Attack – Brute Force** | Brute force HTTP login form | 1,507 | 0.05% |
| **Web Attack – XSS** | Cross-Site Scripting | 652 | 0.023% |
| **Infiltration** | Tấn công xâm nhập nội bộ | 36 | 0.001% |
| **Web Attack – SQL Injection** | SQL Injection vào web form | 21 | 0.0007% |
| **Heartbleed** | Khai thác lỗ hổng OpenSSL CVE-2014-0160 | 11 | 0.0004% |

### 1.5 Mô tả các nhóm features (79 cột)

Features được chia thành các nhóm theo ý nghĩa thống kê mạng:

| Nhóm | Features tiêu biểu | Ý nghĩa |
|---|---|---|
| **Flow cơ bản** | `Flow Duration`, `Destination Port` | Thời gian, port đích |
| **Packet count** | `Total Fwd/Bwd Packets`, `Subflow Fwd/Bwd Packets` | Số gói tin theo chiều |
| **Packet size** | `Fwd/Bwd Packet Length Max/Min/Mean/Std` | Thống kê kích thước gói |
| **Flow rate** | `Flow Bytes/s`, `Flow Packets/s` | Tốc độ truyền |
| **Inter-Arrival Time (IAT)** | `Flow/Fwd/Bwd IAT Mean/Std/Max/Min` | Thời gian giữa các gói |
| **TCP Flags** | `FIN/SYN/RST/PSH/ACK/URG/CWE/ECE Flag Count` | Trạng thái kết nối TCP |
| **Header** | `Fwd/Bwd Header Length` | Độ dài header |
| **Window size** | `Init_Win_bytes_forward/backward` | Kích thước TCP window khởi tạo |
| **Bulk metrics** | `Fwd/Bwd Avg Bytes/Packets/Bulk Rate` | Số liệu bulk transfer |
| **Active/Idle** | `Active/Idle Mean/Std/Max/Min` | Thời gian flow active và idle |

---

## 2. Kết quả phân tích khám phá dữ liệu (EDA)

### 2.1 Các vấn đề chất lượng dữ liệu phát hiện

| # | Vấn đề | Chi tiết phát hiện | Mức độ nghiêm trọng |
|---|---|---|---|
| 1 | **Class imbalance** | BENIGN = 80.3%; 3 lớp < 50 mẫu | 🔴 Rất cao |
| 2 | **Duplicate rows** | 308,381 dòng trùng (~10.9%) | 🔴 Cao |
| 3 | **Infinite values** | `Flow Bytes/s`: 1,485 Inf; `Flow Packets/s`: 2,792 Inf | 🟠 Trung bình |
| 4 | **Missing values** | `Flow Bytes/s`: 64 NaN | 🟡 Thấp |
| 5 | **Constant features** | 8 cột toàn 0 (Bulk Rate, URG, PSH flags) | 🟠 Trung bình |
| 6 | **Duplicate column** | `Fwd Header Length.1` = `Fwd Header Length` | 🟡 Thấp |
| 7 | **Heavy outliers** | 56/78 features có >5% outlier theo IQR | 🔴 Cao |
| 8 | **Feature scale** | Range từ 0-1 (flags) đến ~10^7 (bytes/s) | 🟠 Trung bình |
| 9 | **High correlation** | 27 cặp features có \|r\| > 0.95 | 🟠 Trung bình |

### 2.2 Nhận xét từ visualization

**Phân phối feature (BENIGN vs ATTACK):**
- `Flow Duration`: Attack traffic có duration rất khác nhau — DoS/DDoS có duration ngắn do flood requests; Infiltration có duration dài
- `Total Fwd/Bwd Packets`: DoS Hulk gửi rất nhiều gói về phía forward
- `Flow Bytes/s`, `Flow Packets/s`: Cực kỳ right-skewed, DDoS và DoS có giá trị rất cao
- `Packet Length Mean`: Heartbleed và Bot có kích thước gói đặc trưng riêng

**Correlation heatmap (Top-20 features):**
- Nhóm IAT (`Fwd IAT Total`, `Bwd IAT Total`, `Flow IAT Max`, `Idle Max/Mean/Min`) tương quan với nhau > 0.95 → redundant
- `Flow Bytes/s` tương quan thấp với hầu hết features (vì có nhiều Inf) → feature có noise

---

## 3. Pipeline tiền xử lý dữ liệu

### Tổng quan pipeline

```
Raw Data (79 features | 2,830,743 rows | 843 MB | 15 classes)
         │
         ▼  [Bước 1] Basic Cleaning
    → Strip & deduplicate column names
    → drop_duplicates()               -308,381 rows
    → Inf → NaN → dropna()           -1,564 rows
    → Drop zero-variance features    -8 columns (Bwd PSH Flags, Bulk Rate cols,...)
         │
         ▼  [Bước 2] Class Imbalance
    → Undersample BENIGN (2,095,057 → 200,000)
    → LabelEncoder: string → integer [0..14]
         │
         ▼  [Bước 3] Feature Selection
    → VarianceThreshold(0.01)        -4 features (65 còn lại)
    → Correlation Filter (|r|>0.95)  -27 features (38 còn lại)
         │
         ▼  [Bước 4] Split + Scale
    → Stratified split 70/15/15
    → RobustScaler (fit on train only)
         │
         ▼
Final: 38 features | 625,741 mẫu | 438k/94k/94k (train/val/test)
```

---

### Bước 1 – Làm sạch cơ bản (Basic Data Cleaning)

#### 1.1 Chuẩn hóa tên cột (Strip whitespace)

**Lý do:** CICFlowMeter sinh ra tên cột có khoảng trắng ở đầu — ví dụ `" Flow Duration"` thay vì `"Flow Duration"`. Điều này gây `KeyError` khi truy cập cột và làm cột `Fwd Header Length` bị pandas đổi thành `Fwd Header Length.1` (do tên trùng sau strip).

```python
df.columns = df.columns.str.strip()
df.drop(columns=['Fwd Header Length.1'], inplace=True)  # cột duplicate
```

#### 1.2 Xóa dòng trùng lặp

**Lý do:** 308,381 dòng trùng (~10.9%) phát sinh do:
- Cùng một network flow bị ghi nhiều lần bởi CICFlowMeter
- Các file CSV có thể overlap về thời gian khi merge

**3 tác hại nếu giữ lại:**
1. Model **học vẹt** trên dữ liệu lặp → overfit, generalization kém
2. Nếu split sau đó, cùng sample có thể vừa trong train vừa trong test → **data leakage** (test accuracy phình giả)
3. Vi phạm giả thiết **i.i.d.** (independent and identically distributed) của hầu hết thuật toán ML

```python
df.drop_duplicates(inplace=True)
```

#### 1.3 Xử lý giá trị vô cực (Inf)

**Nguyên nhân:** `Flow Bytes/s = Total_Bytes / Flow_Duration`. Khi `Flow_Duration = 0` (flow rất ngắn, bị làm tròn về 0 microseconds), phép chia cho 0 tạo ra `+Inf`.

$$\text{Flow Bytes/s} = \frac{\text{Total Bytes}}{\text{Flow Duration (s)}} \rightarrow \frac{x}{0} = +\infty$$

**So sánh các cách xử lý:**

| Cách | Ưu điểm | Nhược điểm |
|---|---|---|
| **Drop row** ✅ dùng ở đây | Đơn giản, không gây bias | Mất ~1,564 rows (0.06%) |
| Thay bằng `max` hữu hạn | Giữ nguyên số mẫu | Tạo outlier nhân tạo |
| Thay bằng median của class | Ít biến dạng nhất | Cần biết label trước, phức tạp |
| Log transform | Nén khoảng giá trị | Cần xử lý riêng 0 và âm |

Vì chỉ có ~1,564 rows bị ảnh hưởng (0.055%), **drop là lựa chọn an toàn nhất** – không làm sai phân phối.

#### 1.4 Xóa constant features (Zero Variance)

**Lý do:** Các cột như `Bwd PSH Flags`, `Fwd/Bwd Avg Bulk Rate`, `CWE Flag Count`, `Fwd/Bwd URG Flags` toàn bộ dataset có giá trị **0**.

Về mặt toán học, nếu $\text{Var}(X_i) = 0$ thì:
- Feature không phân biệt được bất kỳ lớp nào
- Ma trận covariance bị **singular** (không khả nghịch) → PCA, LDA lỗi
- Tree models: không bao giờ chọn feature này để split
- Tốn memory và thời gian một cách vô ích

**Tại sao các cột này = 0?** CICFlowMeter thu thập Bulk statistics nhưng trong lab setting này, không có HTTP pipeline hay FTP bulk transfer thực sự → giá trị mặc định 0.

---

### Bước 2 – Xử lý mất cân bằng nhãn (Class Imbalance)

#### Tại sao class imbalance là vấn đề nghiêm trọng?

**Mô hình "lười"** (chỉ predict BENIGN cho tất cả):

| Metric | Mô hình lười | Mô hình tốt |
|---|---|---|
| **Accuracy** | **80.3%** (misleading!) | ~95–99% |
| **Recall – ATTACK** | **0%** (không phát hiện được tấn công nào!) | >90% |
| **Precision – BENIGN** | 80.3% | ~99% |
| **F1-macro** | ~6% | >85% |

→ **Accuracy là một metric gây lừa dối** với imbalanced data. Phải dùng **F1-macro, Recall per-class, MCC**.

#### Chiến lược: Random Undersampling

**Cách làm:** Giảm BENIGN từ 2,095,057 → 200,000 (lấy ngẫu nhiên).

**Tỷ lệ sau undersampling:**
- BENIGN: 200,000 (32%)
- Tổng attack: ~425,741 (68%)
- Tỷ lệ xấp xỉ 1:2 → hợp lý để model học ranh giới

**Lý do chọn 200,000 chứ không ít hơn:**
- DoS Hulk có 172,846 mẫu → giữ BENIGN ≈ 1.15× để không bị bias ngược
- Không quá ít để mất biên quyết định của lưu lượng bình thường

**Nhược điểm:** Vứt bỏ 1.9M mẫu hữu ích → nếu cần giữ nhiều thông tin hơn, dùng **ClusterCentroids** (thay vì random, lấy centroid của cluster).

#### Vấn đề lớp cực hiếm

| Lớp | Mẫu | Vấn đề |
|---|---|---|
| Heartbleed | **11** | Không đủ để học, model không bao giờ predict |
| Web Attack – SQL Injection | **21** | Tương tự |
| Infiltration | **36** | Tương tự |
| Web Attack – XSS | 652 | Khó, cần class_weight hoặc SMOTE |

**Giải pháp:** Xem phần 4 (SMOTE, Label Grouping).

---

### Bước 3 – Feature Selection

#### Tại sao cần chọn lọc feature?

**Curse of Dimensionality:** Với 79 features, không gian feature rất thưa thớt. Để học tốt, số mẫu cần tăng theo hàm mũ của số chiều. Việc giảm chiều giúp:
- Giảm overfitting
- Tăng tốc training
- Dễ diễn giải model hơn
- Loại bỏ nhiễu từ features không liên quan

#### 3.1 VarianceThreshold

$$\text{Loại feature } X_i \text{ nếu } \text{Var}(X_i) < \theta = 0.01$$

Sau Bước 1 đã loại constant (Var=0), bước này loại thêm các features **gần như không thay đổi** — variance nhỏ đồng nghĩa với ít thông tin phân biệt lớp.

Kết quả: 69 → 65 features (loại 4).

#### 3.2 Correlation-based Filtering

**Pearson correlation coefficient:**
$$r_{ij} = \frac{\text{Cov}(X_i, X_j)}{\sigma_{X_i} \cdot \sigma_{X_j}} \in [-1, 1]$$

Nếu $|r_{ij}| > 0.95$: hai features gần như tuyến tính với nhau → giữ một, loại một.

**Tác hại của multicollinearity theo từng loại model:**

| Model | Tác hại |
|---|---|
| **Logistic Regression** | Weights không ổn định, variance cao, khoảng tin cậy rộng |
| **Ridge/Lasso** | Phân tán penalty không đều giữa correlated features |
| **Random Forest** | Feature importance bị chia nhỏ, khó giải thích |
| **Neural Network** | Gradient có hướng tương tự → lãng phí capacity |
| **XGBoost** | Phần nào chịu được, nhưng vẫn tốn thời gian training |

Kết quả: 65 → 38 features (loại 27).

**Nhược điểm của Pearson:** Chỉ phát hiện quan hệ **tuyến tính**. Nếu hai features có quan hệ phi tuyến ($y = x^2$), Pearson sẽ không phát hiện. → Nên dùng thêm **Spearman** (rank-based, ít giả định hơn về phân phối).

---

### Bước 4 – Train/Val/Test Split & Scaling

#### 4.1 Tại sao Split TRƯỚC khi Scale?

**Data Leakage** là lỗi phổ biến nhất trong ML:

```
❌ SAI (data leakage):
   scaler.fit(X_all)           ← scaler "nhìn thấy" test data
   X_train = scaler.transform(X_train)
   X_test  = scaler.transform(X_test)

✅ ĐÚNG:
   scaler.fit(X_train)         ← scaler chỉ học từ train
   X_train = scaler.transform(X_train)
   X_val   = scaler.transform(X_val)
   X_test  = scaler.transform(X_test)
```

Nếu fit scaler trên toàn bộ data, mean và std của scaler bị ảnh hưởng bởi test data → model có "thông tin tương lai" → test accuracy cao giả tạo → model khi deploy thực tế sẽ kém hơn.

#### 4.2 Stratified Split 70/15/15

**Stratified** đảm bảo tỷ lệ mỗi lớp trong train/val/test phản ánh đúng dataset gốc.

**Tại sao cần stratify ở đây:** Heartbleed chỉ có 11 mẫu. Nếu random split (không stratify), rất có thể toàn bộ 11 mẫu rơi vào train, val và test không có mẫu Heartbleed nào → không đánh giá được.

| Tập | Mục đích | Kích thước |
|---|---|---|
| **Train (70%)** | Học trọng số model | 438,268 |
| **Val (15%)** | Tune hyperparameters, early stopping | 93,611 |
| **Test (15%)** | Đánh giá cuối cùng – **chỉ dùng 1 lần** | 93,862 |

#### 4.3 RobustScaler vs các Scaler khác

| Scaler | Công thức | Nhạy cảm outlier | Khi dùng |
|---|---|---|---|
| **StandardScaler** | $x' = (x - \mu) / \sigma$ | **Rất cao** (mean, std bị outlier kéo lệch) | Phân phối normal, ít outlier |
| **MinMaxScaler** | $x' = (x - x_{min}) / (x_{max} - x_{min})$ | **Cực cao** (1 outlier phá cả cột) | Cần output [0,1], không có outlier |
| **RobustScaler** ✅ | $x' = (x - Q_{50}) / IQR$ | **Thấp** (median và IQR không bị outlier ảnh hưởng) | Dữ liệu nhiều outlier (mạng, logs, tài chính) |
| **Log + Standard** | $x' = (\log(x+1) - \mu') / \sigma'$ | Thấp sau transform | Right-skewed nặng |

**RobustScaler** dùng $Q_{50}$ (median) và $IQR = Q_{75} - Q_{25}$ để scale, nên 50% dữ liệu "trung tâm" sẽ nằm trong khoảng tương đối [-1, 1] sau khi scale, bất kể outlier.

> **Lưu ý:** Random Forest, XGBoost, LightGBM **không cần scaling** vì tree-based models chỉ dùng thứ tự giá trị (rank). Logistic Regression, SVM, KNN, và các Neural Network thì **bắt buộc phải scale**.

---

## 4. Các phương pháp tối ưu đề xuất thêm

### A – SMOTE cho lớp cực hiếm

**SMOTE (Synthetic Minority Oversampling Technique)** tạo mẫu tổng hợp thay vì copy:

$$x_{new} = x_i + \lambda \cdot (x_{NN} - x_i), \quad \lambda \sim \text{Uniform}(0, 1)$$

Trong đó $x_{NN}$ là một trong $k$ nearest neighbors cùng lớp với $x_i$.

```python
# Cài đặt: pip install imbalanced-learn
from imblearn.over_sampling import SMOTE, ADASYN, BorderlineSMOTE
from imblearn.combine import SMOTETomek

# ⚠️ Chỉ áp dụng trên TRAIN SET sau khi đã split!
smote = SMOTE(
    sampling_strategy={
        8: 500,   # Heartbleed: 11 → 500
        9: 500,   # Infiltration: 36 → 500
        13: 500,  # SQLi: 21 → 500
    },
    k_neighbors=5,
    random_state=42
)
X_train_resampled, y_train_resampled = smote.fit_resample(X_train_scaled, y_train)

# Hoặc kết hợp SMOTE + Tomek Links (oversample lớp hiếm + loại noise biên):
combined = SMOTETomek(random_state=42)
X_train_clean, y_train_clean = combined.fit_resample(X_train_scaled, y_train)
```

**Biến thể SMOTE:**

| Kỹ thuật | Đặc điểm | Khi dùng |
|---|---|---|
| **SMOTE** | Cơ bản, interpolate đồng đều | Lớp hiếm ít mẫu |
| **ADASYN** | Tạo nhiều mẫu hơn gần ranh giới | Muốn tập trung vùng khó |
| **BorderlineSMOTE** | Chỉ oversample mẫu gần biên | Ranh giới phức tạp |
| **SVMSMOTE** | Dùng SVM xác định vùng safe | Dataset nhỏ, phi tuyến |
| **SMOTETomek** | SMOTE + loại Tomek Links | Vừa oversample vừa clean noise |
| **SMOTEENN** | SMOTE + Edited Nearest Neighbours | Clean aggressive hơn Tomek |

### B – Log Transform cho features right-skewed

**Kiểm tra skewness:**
```python
skew_vals = df[numeric_cols].skew().sort_values(ascending=False)
highly_skewed = skew_vals[skew_vals.abs() > 1.0]
print(f"Features cần log transform: {len(highly_skewed)}")
# Kết quả dự kiến: ~40-50 features
```

**Áp dụng log transform:**
```python
skewed_features = [
    'Flow Bytes/s', 'Packet Length Variance', 'Fwd IAT Total',
    'Bwd IAT Total', 'Flow IAT Std', 'Active Mean', 'Active Max',
    'Idle Mean', 'Idle Max', 'Total Length of Fwd Packets'
]

for feat in skewed_features:
    df_clean[feat] = np.log1p(df_clean[feat].clip(lower=0))
```

**Tại sao `log1p` ($\log(x+1)$)?**
- Xử lý trường hợp $x = 0$ (vì $\log(0) = -\infty$)
- Các cột như `Total Fwd Packets` có thể = 0

Sau log transform kết hợp với RobustScaler sẽ cho kết quả scale tốt hơn đáng kể.

### C – Feature Importance-based Selection

Thay vì chọn feature theo thống kê, để **model tự chọn** dựa trên khả năng phân loại thực sự:

```python
from sklearn.ensemble import RandomForestClassifier

# Train RF nhẹ để đánh giá importance
rf_selector = RandomForestClassifier(
    n_estimators=100, max_depth=15,
    n_jobs=-1, random_state=42, class_weight='balanced'
)
rf_selector.fit(X_train_scaled, y_train)

# Feature importance
importance = pd.Series(
    rf_selector.feature_importances_,
    index=selected_feature_names
).sort_values(ascending=False)

# Giữ features giải thích 95% cumulative importance
cumsum = importance.cumsum()
n_keep = (cumsum < 0.95).sum() + 1
top_features = importance.head(n_keep).index.tolist()
print(f"Giữ {n_keep} features (giải thích 95% importance)")
```

**XGBoost importance** (gain-based) thường tốt hơn RF importance cho bài toán này vì ít bị bias về features có nhiều giá trị unique.

### D – Gộp nhãn (Label Grouping) để xử lý lớp hiếm

Khi một số lớp chỉ có vài chục mẫu, thay vì cố train 15 lớp, có thể:

**Option 1: Gộp theo attack family (15 → 9 lớp)**
```python
attack_family = {
    'BENIGN':                         'BENIGN',
    'DoS Hulk':                       'DoS_DDoS',
    'DoS GoldenEye':                  'DoS_DDoS',
    'DoS slowloris':                  'DoS_DDoS',
    'DoS Slowhttptest':               'DoS_DDoS',
    'DDoS':                           'DoS_DDoS',
    'PortScan':                       'PortScan',
    'FTP-Patator':                    'Brute_Force',
    'SSH-Patator':                    'Brute_Force',
    'Bot':                            'Bot',
    'Web Attack \ufffd Brute Force':  'Web_Attack',
    'Web Attack \ufffd XSS':          'Web_Attack',
    'Web Attack \ufffd Sql Injection':'Web_Attack',
    'Infiltration':                   'Infiltration_Other',
    'Heartbleed':                     'Infiltration_Other',
}
df_clean['Label_grouped'] = df_clean['Label'].map(attack_family)
```

Kết quả: `DoS_DDoS` có 352,656 mẫu, `Infiltration_Other` có 47 mẫu (vẫn ít nhưng tốt hơn).

**Option 2: Hierarchical Classification (2 cấp)**
- **Level 1:** Binary – BENIGN vs ATTACK
- **Level 2:** Nếu là ATTACK → phân loại loại tấn công

Ưu điểm: Level 1 đạt accuracy ~99%; Level 2 train trên tập cân bằng hơn (chỉ attack samples).

### E – Noise Removal: Tomek Links & ENN

**Tomek Links:** Cặp $(x_i, x_j)$ thuộc 2 lớp khác nhau mà không có điểm nào khác nằm giữa chúng — những điểm này nằm **ngay tại ranh giới quyết định**, thường là noise hoặc mẫu overlap.

```python
from imblearn.under_sampling import TomekLinks, EditedNearestNeighbours

# Chỉ loại từ lớp đa số (BENIGN)
tl = TomekLinks(sampling_strategy='majority', n_jobs=-1)
X_clean, y_clean = tl.fit_resample(X_train_scaled, y_train)

# ENN mạnh hơn: loại mẫu bị misclassify bởi KNN
enn = EditedNearestNeighbours(n_neighbors=3, sampling_strategy='majority')
X_clean, y_clean = enn.fit_resample(X_train_scaled, y_train)
```

### F – Spearman Correlation thay vì Pearson

Vì network traffic features phân phối **không normal** và có nhiều outlier:

```python
# Spearman: dựa trên rank, không giả định phân phối
corr_spearman = df_sample[kept_cols].corr(method='spearman').abs()
upper_sp = corr_spearman.where(np.triu(np.ones_like(corr_spearman, dtype=bool), k=1))
high_corr_spearman = [col for col in upper_sp.columns if any(upper_sp[col] > 0.95)]
```

---

## 5. Các mô hình đề xuất để train

Dưới đây là 7 mô hình được đề xuất từ đơn giản đến phức tạp, mỗi loại có điểm mạnh riêng với bài toán phân loại tấn công mạng. **Nên train song song để so sánh.**

---

### Mô hình 1: Random Forest (Baseline tốt nhất)

**Lý do chọn:** RF là model đầu tiên nên thử với tabular data dạng network traffic:
- Không cần scaling (tree-based)
- Xử lý tốt class imbalance qua `class_weight='balanced'`
- Feature importance tự động
- Ít overffit với `max_depth` giới hạn
- Hiệu năng tốt out-of-the-box

```python
from sklearn.ensemble import RandomForestClassifier

rf = RandomForestClassifier(
    n_estimators=300,
    max_depth=20,
    min_samples_leaf=5,
    max_features='sqrt',           # sqrt(38) ≈ 6 features per split
    class_weight='balanced',       # xử lý imbalance
    n_jobs=-1,
    random_state=42
)
rf.fit(X_train_scaled, y_train)
```

**Hyperparameters quan trọng:**
- `n_estimators`: càng nhiều càng tốt (đến khi hội tụ), thường 200-500
- `max_depth`: giới hạn để tránh overfit, thử 10-30
- `class_weight='balanced'`: tự tính weight nghịch đảo với số mẫu mỗi lớp

---

### Mô hình 2: XGBoost (Thường tốt nhất với tabular data)

**Lý do chọn:** XGBoost thường là state-of-the-art cho tabular data:
- Gradient boosting → mỗi tree học từ lỗi của tree trước
- Built-in regularization (L1, L2) → tránh overfit
- `scale_pos_weight` hoặc `sample_weight` để xử lý imbalance
- Rất nhanh với `tree_method='hist'`

```python
import xgboost as xgb

xgb_model = xgb.XGBClassifier(
    n_estimators=500,
    max_depth=8,
    learning_rate=0.05,
    subsample=0.8,
    colsample_bytree=0.8,
    min_child_weight=5,
    gamma=0.1,                     # minimum loss reduction
    reg_alpha=0.1,                 # L1 regularization
    reg_lambda=1.0,                # L2 regularization
    use_label_encoder=False,
    eval_metric='mlogloss',
    tree_method='hist',            # nhanh hơn với dataset lớn
    n_jobs=-1,
    random_state=42,
    early_stopping_rounds=20       # dừng sớm nếu val loss không giảm
)

xgb_model.fit(
    X_train_scaled, y_train,
    eval_set=[(X_val_scaled, y_val)],
    verbose=50
)
```

---

### Mô hình 3: LightGBM (Nhanh nhất, phù hợp dataset lớn)

**Lý do chọn:** LightGBM được thiết kế cho large-scale data:
- Leaf-wise growth (thay vì level-wise như XGBoost) → nhanh hơn 10-20x
- `is_unbalance=True` xử lý imbalance tự động
- Hỗ trợ tốt categorical features
- RAM-efficient hơn hẳn XGBoost

```python
import lightgbm as lgb

lgb_model = lgb.LGBMClassifier(
    n_estimators=500,
    max_depth=10,
    num_leaves=63,                 # 2^max_depth - 1
    learning_rate=0.05,
    feature_fraction=0.8,
    bagging_fraction=0.8,
    bagging_freq=5,
    min_child_samples=20,
    reg_alpha=0.1,
    reg_lambda=1.0,
    is_unbalance=True,             # xử lý imbalance
    n_jobs=-1,
    random_state=42,
    verbose=-1
)

callbacks = [lgb.early_stopping(20), lgb.log_evaluation(50)]
lgb_model.fit(
    X_train_scaled, y_train,
    eval_set=[(X_val_scaled, y_val)],
    callbacks=callbacks
)
```

---

### Mô hình 4: Multi-Layer Perceptron / Neural Network

**Lý do chọn:** Neural Network có thể học được các pattern phi tuyến phức tạp mà tree models bỏ qua:
- Phù hợp khi features sau log transform gần normal
- Có thể học representation tốt hơn với data lớn
- Dễ mở rộng thành kiến trúc sâu hơn

```python
import torch
import torch.nn as nn

class AttackClassifier(nn.Module):
    def __init__(self, input_dim=38, num_classes=15, dropout=0.3):
        super().__init__()
        self.network = nn.Sequential(
            nn.Linear(input_dim, 256),
            nn.BatchNorm1d(256),
            nn.ReLU(),
            nn.Dropout(dropout),

            nn.Linear(256, 128),
            nn.BatchNorm1d(128),
            nn.ReLU(),
            nn.Dropout(dropout),

            nn.Linear(128, 64),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.Dropout(dropout / 2),

            nn.Linear(64, num_classes)
        )

    def forward(self, x):
        return self.network(x)

# Loss với class weights để xử lý imbalance
counts = np.bincount(y_train)
weights = 1.0 / counts
weights = torch.FloatTensor(weights / weights.sum())
criterion = nn.CrossEntropyLoss(weight=weights)
optimizer = torch.optim.Adam(model.parameters(), lr=1e-3, weight_decay=1e-4)
scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(optimizer, patience=5)
```

**Cải tiến kiến trúc:** Thêm **Residual connections** (như ResNet) nếu mạng sâu hơn 4 layers.

---

### Mô hình 5: CatBoost (Xử lý imbalance tốt)

**Lý do chọn:** CatBoost của Yandex, đặc biệt mạnh với:
- Ordered boosting → ít data leakage nội bộ hơn XGBoost
- `auto_class_weights='Balanced'` xử lý imbalance rất tốt
- Ít cần tune hyperparameters nhất trong các boosting methods

```python
from catboost import CatBoostClassifier

cat_model = CatBoostClassifier(
    iterations=500,
    depth=8,
    learning_rate=0.05,
    l2_leaf_reg=3.0,
    auto_class_weights='Balanced',
    eval_metric='TotalF1',         # F1 làm metric đánh giá trực tiếp
    use_best_model=True,
    early_stopping_rounds=20,
    random_seed=42,
    verbose=50,
    task_type='GPU'                # Nếu có GPU
)

cat_model.fit(
    X_train_scaled, y_train,
    eval_set=(X_val_scaled, y_val)
)
```

---

### Mô hình 6: Logistic Regression (Baseline đối chiếu)

Nên train LR để làm **baseline đơn giản** để đối chiếu:

```python
from sklearn.linear_model import LogisticRegression

lr = LogisticRegression(
    C=1.0,                         # 1/lambda (regularization)
    multi_class='multinomial',
    solver='lbfgs',
    max_iter=1000,
    class_weight='balanced',
    n_jobs=-1,
    random_state=42
)
lr.fit(X_train_scaled, y_train)
```

---

### Mô hình 7: Ensemble (Voting / Stacking)

Kết hợp nhiều model để giảm variance và bias:

```python
from sklearn.ensemble import VotingClassifier, StackingClassifier

# Soft voting (trung bình xác suất)
voting = VotingClassifier(
    estimators=[
        ('rf', rf),
        ('lgbm', lgb_model),
        ('xgb', xgb_model),
    ],
    voting='soft',
    n_jobs=-1
)

# Hoặc Stacking với meta-learner
stacking = StackingClassifier(
    estimators=[
        ('rf', rf),
        ('lgbm', lgb_model),
        ('xgb', xgb_model),
    ],
    final_estimator=LogisticRegression(class_weight='balanced'),
    cv=5,
    n_jobs=-1
)
```

---

### Bảng so sánh tổng hợp 7 mô hình

| Model | Tốc độ train | Cần scaling | Xử lý imbalance | Diễn giải được | Phù hợp với dataset này |
|---|---|---|---|---|---|
| **Logistic Regression** | ⚡⚡⚡ | Bắt buộc | class_weight | Cao | Baseline |
| **Random Forest** | ⚡⚡ | Không | class_weight | Trung bình | ✅ Rất tốt |
| **XGBoost** | ⚡⚡ | Không | sample_weight | Trung bình | ✅ Rất tốt |
| **LightGBM** | ⚡⚡⚡ | Không | is_unbalance | Trung bình | ✅ Tốt nhất large-scale |
| **CatBoost** | ⚡⚡ | Không | auto | Trung bình | ✅ Ít tune |
| **MLP/Neural Net** | ⚡ (GPU) | Bắt buộc | class_weight | Thấp | ✅ Tốt nếu log transform |
| **Ensemble** | ⚡ (chậm nhất) | Tùy | Theo base | Thấp | ✅ Tốt nhất về accuracy |

---

## 6. Metrics đánh giá

### 6.1 Tại sao Accuracy không phù hợp?

Với 15 lớp mất cân bằng, accuracy có thể **gây hiểu nhầm nghiêm trọng**:
- Model predict BENIGN 100% → Accuracy = 80.3% nhưng hoàn toàn vô dụng
- Heartbleed (11 mẫu / 625k) sai 100% vẫn không ảnh hưởng accuracy

### 6.2 Các metrics được khuyến nghị

#### F1-Score dạng Macro

$$F1\text{-}\text{macro} = \frac{1}{K} \sum_{k=1}^{K} \frac{2 \cdot P_k \cdot R_k}{P_k + R_k}$$

- **Trung bình không có trọng số** – mỗi lớp đóng góp bằng nhau dù số mẫu khác nhau
- **Phù hợp nhất** khi muốn model tốt đều trên **tất cả** lớp, kể cả lớp hiếm
- Mục tiêu: **F1-macro > 0.85**

#### F1-Score dạng Weighted

$$F1\text{-}\text{weighted} = \frac{\sum_k n_k \cdot F1_k}{\sum_k n_k}$$

- Trung bình có trọng số theo số mẫu – lớp nhiều mẫu ảnh hưởng nhiều hơn
- Phản ánh hiệu năng thực tế khi deploy (traffic thực phần lớn là BENIGN)
- Mục tiêu: **F1-weighted > 0.97**

#### Per-class Recall (Detection Rate)

$$\text{Recall}_k = \frac{TP_k}{TP_k + FN_k}$$

- Với bài toán bảo mật, **Recall quan trọng hơn Precision** (bỏ sót tấn công nguy hiểm hơn báo nhầm)
- Đặt ngưỡng: **Recall_attack > 0.90** cho tất cả lớp tấn công
- **Recall_BENIGN > 0.95** (tránh block traffic hợp lệ quá nhiều)

#### Matthews Correlation Coefficient (MCC)

$$MCC = \frac{TP \cdot TN - FP \cdot FN}{\sqrt{(TP+FP)(TP+FN)(TN+FP)(TN+FN)}}$$

- Tổng quát cho multiclass, giá trị trong [-1, 1]
- **+1**: perfect prediction; **0**: random; **-1**: ngược hoàn toàn
- **Tốt nhất cho imbalanced multiclass** – không bị mislead bởi class dominance
- Mục tiêu: **MCC > 0.85**

#### Confusion Matrix

```python
from sklearn.metrics import confusion_matrix, ConfusionMatrixDisplay
import matplotlib.pyplot as plt

cm = confusion_matrix(y_test, y_pred)
disp = ConfusionMatrixDisplay(
    confusion_matrix=cm,
    display_labels=le.classes_
)
fig, ax = plt.subplots(figsize=(18, 14))
disp.plot(ax=ax, xticks_rotation=45, colorbar=True, cmap='Blues')
```

Từ confusion matrix:
- Quan sát lỗi giữa các lớp tương tự nhau (DoS Hulk vs DDoS)
- Phát hiện lớp nào bị predict nhầm nhiều nhất
- Quyết định có nên gộp nhãn không

#### AUC-ROC (One-vs-Rest)

```python
from sklearn.metrics import roc_auc_score

# One-vs-Rest AUC cho multiclass
auc = roc_auc_score(
    y_test, model.predict_proba(X_test_scaled),
    multi_class='ovr',
    average='macro'
)
```

#### Cohen's Kappa

$$\kappa = \frac{p_o - p_e}{1 - p_e}$$

- Đo mức độ đồng thuận vượt trên chance, cũng phù hợp với imbalanced data
- Mục tiêu: $\kappa > 0.90$

---

### 6.3 Code đánh giá tổng hợp

```python
from sklearn.metrics import (
    classification_report, confusion_matrix, f1_score,
    roc_auc_score, matthews_corrcoef, cohen_kappa_score
)

def full_evaluation(model, X_test, y_test, label_names, model_name="Model"):
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test) if hasattr(model, 'predict_proba') else None

    print(f"\n{'='*60}")
    print(f"  {model_name}")
    print(f"{'='*60}")

    # Per-class metrics
    print(classification_report(y_test, y_pred, target_names=label_names, digits=4))

    # Summary metrics
    f1_mac = f1_score(y_test, y_pred, average='macro')
    f1_wt  = f1_score(y_test, y_pred, average='weighted')
    mcc    = matthews_corrcoef(y_test, y_pred)
    kappa  = cohen_kappa_score(y_test, y_pred)

    print(f"F1-Macro   : {f1_mac:.4f}")
    print(f"F1-Weighted: {f1_wt:.4f}")
    print(f"MCC        : {mcc:.4f}")
    print(f"Cohen Kappa: {kappa:.4f}")

    if y_proba is not None:
        auc = roc_auc_score(y_test, y_proba, multi_class='ovr', average='macro')
        print(f"AUC-ROC    : {auc:.4f}")

    return {
        'model': model_name,
        'f1_macro': f1_mac, 'f1_weighted': f1_wt,
        'mcc': mcc, 'kappa': kappa
    }
```

---

### 6.4 Bảng mục tiêu metric

| Metric | Mức độ chấp nhận được | Mục tiêu tốt | Xuất sắc |
|---|---|---|---|
| **F1-Macro** | > 0.75 | > 0.85 | > 0.93 |
| **F1-Weighted** | > 0.93 | > 0.97 | > 0.99 |
| **MCC** | > 0.75 | > 0.85 | > 0.93 |
| **Recall (ATTACK classes)** | > 0.80 | > 0.90 | > 0.95 |
| **Cohen Kappa** | > 0.80 | > 0.90 | > 0.95 |
| **AUC-ROC (macro OvR)** | > 0.95 | > 0.98 | > 0.99 |

---

## 7. Chiến lược thực nghiệm

### 7.1 Thứ tự thực hiện khuyến nghị

```
Giai đoạn 1: Baseline (1-2 ngày)
  ├── Train Logistic Regression (baseline)
  ├── Train Random Forest (100 trees) nhanh
  └── Đánh giá: F1-macro, Confusion Matrix

Giai đoạn 2: Strong models (2-3 ngày)
  ├── Train XGBoost với early stopping
  ├── Train LightGBM với early stopping
  └── So sánh với Giai đoạn 1

Giai đoạn 3: Cải thiện data (1-2 ngày)
  ├── Thêm Log Transform cho skewed features
  ├── Thêm SMOTE cho lớp hiếm (train set only)
  └── Retrain best model từ Giai đoạn 2

Giai đoạn 4: Neural Network (2-3 ngày)
  ├── Train MLP cơ bản (3-4 layers)
  ├── Tune batch_size, dropout, learning_rate
  └── So sánh với tree models

Giai đoạn 5: Ensemble & Final (1-2 ngày)
  ├── Soft Voting của top-3 models
  ├── Final evaluation trên TEST SET (1 lần duy nhất!)
  └── Phân tích error: Confusion matrix, per-class recall
```

### 7.2 Hyperparameter Tuning

```python
# Optuna – framework tự động tuning hiệu quả
import optuna

def objective(trial):
    params = {
        'n_estimators': trial.suggest_int('n_estimators', 100, 500),
        'max_depth': trial.suggest_int('max_depth', 5, 20),
        'learning_rate': trial.suggest_float('learning_rate', 0.01, 0.3, log=True),
        'subsample': trial.suggest_float('subsample', 0.6, 1.0),
        'colsample_bytree': trial.suggest_float('colsample_bytree', 0.6, 1.0),
    }
    model = xgb.XGBClassifier(**params, random_state=42, n_jobs=-1)
    model.fit(X_train_scaled, y_train,
              eval_set=[(X_val_scaled, y_val)],
              early_stopping_rounds=20, verbose=False)
    y_pred = model.predict(X_val_scaled)
    return f1_score(y_val, y_pred, average='macro')

study = optuna.create_study(direction='maximize')
study.optimize(objective, n_trials=50, timeout=3600)
print("Best params:", study.best_params)
```

### 7.3 Cross-Validation chú ý

Với dataset này, **không dùng standard K-Fold**. Phải dùng:

```python
from sklearn.model_selection import StratifiedKFold

skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
scores = cross_val_score(model, X_final, y,
                          cv=skf, scoring='f1_macro', n_jobs=-1)
```

Lý do: Stratified đảm bảo mỗi fold có đại diện của tất cả 15 lớp (đặc biệt lớp có 11 mẫu).

### 7.4 Checklist trước khi công bố kết quả

- [ ] SMOTE **chỉ** được áp dụng trên train set
- [ ] Scaler **chỉ** được fit trên train set
- [ ] Test set **chưa từng** được dùng trong quá trình tune model
- [ ] Report F1-macro, F1-weighted, MCC đồng thời (không chỉ accuracy)
- [ ] Báo cáo per-class recall, đặc biệt cho lớp hiếm
- [ ] Confusion matrix được vẽ và phân tích
- [ ] Ghi lại version của sklearn, XGBoost, LightGBM để tái lập kết quả

---

## 8. Kết quả thực nghiệm

### 8.1 Môi trường thực nghiệm

| Thành phần | Chi tiết |
|---|---|
| **OS** | Windows |
| **GPU** | NVIDIA GeForce GTX 1660 SUPER (6 GB VRAM) |
| **Python** | 3.13.3 |
| **scikit-learn** | 1.8.0 |
| **LightGBM** | 4.6.0 |
| **XGBoost** | 3.2.0 |
| **pandas** | 3.0.1 |
| **numpy** | 2.4.2 |

### 8.2 Dữ liệu sau tiền xử lý

| Thuộc tính | Giá trị |
|---|---|
| **Mẫu ban đầu** | 2,830,743 |
| **Mẫu sau xử lý** | 625,741 |
| **Features ban đầu** | 79 |
| **Features sau lọc** | 38 |
| **Train / Val / Test** | 438,268 / 93,611 / 93,862 (70/15/15) |
| **Scaling** | RobustScaler (fit trên train) |

### 8.3 Kết quả các mô hình đơn lẻ

| Model | Val Accuracy | Test Accuracy | Val Macro F1 | Test Macro F1 | Thời gian train |
|---|---|---|---|---|---|
| **Decision Tree** (max_depth=20, class_weight='balanced') | 0.9957 | 0.9958 | 0.8652 | 0.8851 | 5.9s |
| **Random Forest** (300 trees, class_weight='balanced_subsample') | 0.9978 | 0.9979 | 0.8817 | 0.8960 | 64.4s |
| **LightGBM** (early stop @ 100/500 iter) | 0.9978 | 0.9979 | 0.9108 | 0.9271 | 16.8s |
| **XGBoost** (500 iter, sample_weight='balanced') | 0.9977 | 0.9979 | 0.9052 | 0.9208 | 81.5s |

#### Nhận xét mô hình đơn lẻ

- **Decision Tree**: Đạt F1-macro = 0.885 chỉ trong 5.9s — hiệu quả nhất về tốc độ. Tham khảo từ [noushinpervez/Intrusion-Detection-CICIDS2017](https://github.com/noushinpervez/Intrusion-Detection-CICIDS2017). Ranh giới quyết định rõ ràng trong dữ liệu mạng giúp Decision Tree phân loại tốt. Điểm yếu: precision thấp trên Web Attack – XSS (0.42) và SQL Injection (0.29).

- **Random Forest**: Macro F1 = 0.896, cải thiện so với Decision Tree nhờ ensemble 300 trees. Feature importance tập trung vào `Destination Port` (0.092) và `Init_Win_bytes_backward` (0.073). Điểm yếu: Web Attack – XSS chỉ đạt F1 = 0.46.

- **LightGBM**: **Mô hình đơn lẻ tốt nhất** — Macro F1 = 0.927 với thời gian train chỉ 16.8s (nhanh nhất trong các ensemble models). Early stopping dừng tại 100/500 iterations. Leaf-wise growth giúp LightGBM phân biệt tốt hơn các lớp hiếm, đặc biệt SQL Injection đạt F1 = 1.00 (3/3 mẫu test).

- **XGBoost**: Macro F1 = 0.921, xếp thứ 2 sau LightGBM. Feature importance khác biệt so với RF — XGBoost đề cao `Bwd Packet Length Min` (0.11) và `Fwd PSH Flags` (0.067). SQL Injection cũng đạt F1 = 1.00. Thời gian train lâu hơn LightGBM (81.5s vs 16.8s) do tree_method='hist' trên CPU.

### 8.4 Kết quả Ensemble

| Phương pháp Ensemble | Val Accuracy | Test Accuracy | Val Macro F1 | Test Macro F1 |
|---|---|---|---|---|
| **Soft Voting** (equal weights) | 0.9979 | 0.9980 | 0.9134 | 0.9167 |
| **Weighted Voting** (weights ∝ val F1) | 0.9979 | 0.9981 | 0.9136 | 0.9175 |
| **Stacking** (meta-LR) | 0.9976 | 0.9978 | 0.8875 | 0.8960 |

#### Nhận xét Ensemble

- **Soft Voting** (F1 = 0.917) và **Weighted Voting** (F1 = 0.918): Cả hai đều cải thiện so với Decision Tree và Random Forest đơn lẻ, nhưng không vượt được LightGBM (0.927). Nguyên nhân: do 4 base models đều là tree-based với hiệu suất gần nhau (F1: 0.885–0.927), trọng số gần bằng nhau (0.24–0.26), nên ensemble chủ yếu "trung bình hóa" thay vì bổ sung thông tin mới.

- **Stacking** (meta-LR, F1 = 0.896): Thấp hơn LightGBM và XGBoost vì meta-learner (Logistic Regression) chỉ train trên validation set. Tuy nhiên, Stacking đạt recall cao nhất cho Infiltration (100%) nhờ kết hợp tốt các tín hiệu từ 4 base models.

### 8.5 Bảng xếp hạng tổng hợp

| Hạng | Model / Ensemble | Test Macro F1 | Test Accuracy |
|---|---|---|---|
| 🥇 1 | **LightGBM** | **0.9271** | **0.9979** |
| 🥈 2 | XGBoost | 0.9208 | 0.9979 |
| 🥉 3 | Ensemble – Weighted Voting | 0.9175 | 0.9981 |
| 4 | Ensemble – Soft Voting | 0.9167 | 0.9980 |
| 5 | Ensemble – Stacking | 0.8960 | 0.9978 |
| 6 | Random Forest | 0.8960 | 0.9979 |
| 7 | Decision Tree | 0.8851 | 0.9958 |

### 8.6 Đánh giá theo bảng mục tiêu

| Metric | Mục tiêu | Kết quả (LightGBM) | Đánh giá |
|---|---|---|---|
| **F1-Macro** | > 0.85 (tốt), > 0.93 (xuất sắc) | **0.9271** | ✅ Tốt (gần xuất sắc) |
| **Accuracy** | > 0.99 | **0.9979** | ✅ Đạt |

> **Lưu ý:** Tất cả 4 model đơn lẻ đều đạt mức "tốt" (F1-macro > 0.85), đáp ứng mục tiêu cần tối thiểu 4 model có kết quả cao để đưa vào ensemble dự đoán.

### 8.7 Kết luận và hướng cải thiện

**Kết luận:**
- Bài toán phân loại 15 lớp tấn công mạng CIC-IDS 2017 đạt kết quả **tốt** với LightGBM đơn lẻ (F1-macro = 0.927) và tất cả 4 models đều F1 > 0.88.
- Tree-based models chiếm ưu thế tuyệt đối trên dữ liệu tabular network traffic — cả 4 model (DT, RF, LightGBM, XGBoost) đều hoạt động xuất sắc.
- Ensemble không vượt LightGBM đơn lẻ vì các base models quá đồng nhất (đều tree-based). Để ensemble hiệu quả hơn, cần đa dạng hóa loại model (thêm KNN, SVM, hoặc Neural Network mạnh).

**Hướng cải thiện:**
1. **SMOTE cho lớp hiếm**: Tạo mẫu tổng hợp cho Heartbleed (11), SQL Injection (21), Infiltration (36) để cải thiện recall các lớp này.
2. **Stacking cải thiện**: Dùng K-Fold cross-validation trên train set thay vì train meta-learner trên validation set.
3. **Hyperparameter tuning**: Dùng Optuna để tối ưu LightGBM và XGBoost — có thể đạt F1 > 0.93.
4. **Thêm model đa dạng**: KNN hoặc SVM (tham khảo reference repo) để tăng diversity cho ensemble.
5. **Log transform**: Áp dụng trên skewed features trước khi train để cải thiện hiệu suất tổng thể.

---

## Tổng kết

| Khía cạnh | Đã làm | Đề xuất thêm |
|---|---|---|
| **Cleaning** | Strip, dedup, Inf, constant cols | ✅ Đủ |
| **Imbalance** | Undersample BENIGN, class_weight='balanced' | ➕ SMOTE cho Heartbleed/SQLi/Infiltration |
| **Feature Transform** | Không | ➕ Log transform skewed features |
| **Feature Selection** | VarianceThreshold + Correlation (79→38) | ➕ RF/XGB Importance-based |
| **Scaling** | RobustScaler | ➕ Kết hợp Log + RobustScaler |
| **Split** | Stratified 70/15/15 | ✅ Đủ |
| **Models** | DT, RF, LightGBM, XGBoost | ➕ KNN, SVM, CatBoost (đa dạng hóa ensemble) |
| **Ensemble** | Soft Voting, Weighted Voting, Stacking | ➕ Stacking w/ K-Fold CV |
| **Metrics** | F1-macro, Accuracy, Precision, Recall | ➕ MCC, AUC-ROC |
| **Best F1-macro** | **0.9271 (LightGBM)** | ➕ Optuna tuning → 0.93+ |

> **Thứ tự hiệu quả thực tế:** LightGBM (0.927) > XGBoost (0.921) > Weighted Voting (0.918) > Random Forest (0.896) > Decision Tree (0.885)
>
> **Metric chính:** F1-macro (phản ánh đúng nhất khả năng detect tất cả loại tấn công kể cả lớp hiếm)

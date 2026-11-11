# E1 Full-Protocol Latency Breakdown

## 0. Parameter Table

| n | fo=fn | K=fo+1 | L=no−fo | Practical κ(orig) | Practical κ(high) | cprop(orig) | cprop(high) | cval | qval |
|---|---|---|---|---|---|---|---|---|---|
| 64 | 21 | 22 | 43 | 20 | 22 | 16 | 22 | 43 | 22 |
| 128 | 42 | 43 | 86 | 26 | 43 | 19 | 37 | 85 | 43 |

---

## 1. End-to-End Latency (Default AWS Network, s)

| Configuration | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 | Run 6 | Run 7 | Run 8 | Run 9 | Run 10 | Mean | Std Dev |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ARL orig n=64 | 21.64 | 22.55 | 20.90 | 24.30 | 24.14 | 23.70 | 23.44 | 25.03 | 22.53 | 25.37 | 23.36 | 1.45 |
| ARL high n=64 | 25.59 | 28.10 | 27.36 | 28.35 | 24.13 | 25.11 | 22.58 | 23.26 | 27.98 | 25.35 | 25.78 | 2.09 |
| ARL orig n=128 | 50.00 | 50.94 | 46.17 | 50.34 | 51.48 | 45.24 | 48.64 | 47.27 | 45.89 | 46.57 | 48.25 | 2.31 |
| ARL high n=128 | 48.01 | 51.76 | 50.94 | 51.91 | 57.43 | 52.98 | 56.11 | 52.12 | 54.02 | 56.15 | 53.14 | 2.84 |
| Practical orig n=64 | 22.39 | 24.44 | 22.76 | 25.63 | 23.99 | 24.55 | 26.22 | 24.90 | 25.74 | 25.31 | 24.59 | 1.26 |
| Practical high n=64 | 29.02 | 32.80 | 27.62 | 27.54 | 29.59 | 28.07 | 29.20 | 28.48 | 28.86 | 24.95 | 28.61 | 1.97 |
| Practical orig n=128 | 58.49 | 50.91 | 57.08 | 51.32 | 53.18 | 51.33 | 51.54 | 51.39 | 43.72 | 52.03 | 52.10 | 3.95 |
| Practical high n=128 | 75.33 | 89.00 | 80.87 | 78.44 | 77.60 | 90.18 | 80.42 | 81.70 | 88.29 | 83.79 | 82.56 | 5.12 |

---

## 2. ARL-ADKR Phase Timings (s)

| Configuration | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 | Run 6 | Run 7 | Run 8 | Run 9 | Run 10 | Mean | Std Dev |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| n=64 orig Total | 21.64 | 22.55 | 20.90 | 24.30 | 24.14 | 23.70 | 23.44 | 25.03 | 22.53 | 25.37 | 23.36 | 1.45 |
| n=64 orig — Online setup | 0.062 | 0.084 | 0.079 | 0.067 | 0.074 | 0.077 | 0.066 | 0.076 | 0.049 | 0.068 | 0.07 | 0.01 |
| n=64 orig — Component generation and dispersal | 1.96 | 2.13 | 2.25 | 2.25 | 1.90 | 1.91 | 1.92 | 2.24 | 2.15 | 2.29 | 2.10 | 0.16 |
| n=64 orig — Candidate construction and certification | 14.95 | 15.51 | 13.38 | 16.82 | 17.26 | 16.33 | 16.20 | 17.47 | 15.20 | 18.08 | 16.12 | 1.40 |
| n=64 orig — Aggregate agreement | 1.37 | 1.43 | 1.58 | 1.74 | 1.56 | 1.63 | 1.52 | 1.40 | 1.51 | 1.47 | 1.52 | 0.11 |
| n=64 orig — Decision certificate and handoff | 0.135 | 0.149 | 0.181 | 0.147 | 0.179 | 0.133 | 0.193 | 0.158 | 0.155 | 0.170 | 0.16 | 0.02 |
| n=64 orig — New-committee aggregate recovery | 2.07 | 2.20 | 2.23 | 2.11 | 1.97 | 2.43 | 2.38 | 2.26 | 2.25 | 2.31 | 2.22 | 0.14 |
| n=64 orig — Remaining validation, share exchange and output | 1.09 | 1.05 | 1.20 | 1.17 | 1.20 | 1.19 | 1.16 | 1.43 | 1.22 | 0.98 | 1.17 | 0.12 |
| n=64 high Total | 25.59 | 28.10 | 27.36 | 28.35 | 24.13 | 25.11 | 22.58 | 23.26 | 27.98 | 25.35 | 25.78 | 2.09 |
| n=64 high — Online setup | 0.083 | 0.086 | 0.093 | 0.072 | 0.074 | 0.082 | 0.077 | 0.059 | 0.085 | 0.089 | 0.08 | 0.01 |
| n=64 high — Component generation and dispersal | 2.26 | 2.48 | 2.50 | 2.32 | 1.98 | 2.41 | 2.21 | 2.34 | 2.33 | 2.38 | 2.32 | 0.15 |
| n=64 high — Candidate construction and certification | 18.40 | 20.11 | 19.60 | 21.15 | 17.48 | 18.06 | 15.49 | 16.10 | 20.09 | 17.83 | 18.43 | 1.82 |
| n=64 high — Aggregate agreement | 1.62 | 1.78 | 1.67 | 1.76 | 1.53 | 1.56 | 1.74 | 1.57 | 1.76 | 1.80 | 1.68 | 0.10 |
| n=64 high — Decision certificate and handoff | 0.182 | 0.203 | 0.218 | 0.185 | 0.163 | 0.155 | 0.189 | 0.164 | 0.178 | 0.162 | 0.18 | 0.02 |
| n=64 high — New-committee aggregate recovery | 2.39 | 2.64 | 2.42 | 2.11 | 2.17 | 2.07 | 2.10 | 2.31 | 2.64 | 2.35 | 2.32 | 0.21 |
| n=64 high — Remaining validation, share exchange and output | 0.651 | 0.801 | 0.856 | 0.757 | 0.729 | 0.774 | 0.775 | 0.719 | 0.897 | 0.740 | 0.77 | 0.07 |
| n=128 orig Total | 50.00 | 50.94 | 46.17 | 50.34 | 51.48 | 45.24 | 48.64 | 47.27 | 45.89 | 46.57 | 48.25 | 2.31 |
| n=128 orig — Online setup | 0.101 | 0.106 | 0.109 | 0.115 | 0.096 | 0.104 | 0.081 | 0.092 | 0.104 | 0.092 | 0.10 | 0.01 |
| n=128 orig — Component generation and dispersal | 3.48 | 3.43 | 3.83 | 3.15 | 3.63 | 3.23 | 3.66 | 2.81 | 3.44 | 3.14 | 3.38 | 0.30 |
| n=128 orig — Candidate construction and certification | 36.02 | 37.06 | 32.06 | 36.69 | 35.98 | 30.96 | 34.93 | 34.08 | 32.00 | 32.83 | 34.26 | 2.19 |
| n=128 orig — Aggregate agreement | 2.89 | 2.64 | 2.64 | 2.37 | 2.94 | 2.52 | 2.32 | 2.80 | 2.81 | 2.59 | 2.65 | 0.21 |
| n=128 orig — Decision certificate and handoff | 0.298 | 0.249 | 0.310 | 0.313 | 0.303 | 0.271 | 0.286 | 0.294 | 0.276 | 0.299 | 0.29 | 0.02 |
| n=128 orig — New-committee aggregate recovery | 3.79 | 4.27 | 4.26 | 4.00 | 4.55 | 4.37 | 3.89 | 4.11 | 3.54 | 4.21 | 4.10 | 0.30 |
| n=128 orig — Remaining validation, share exchange and output | 3.42 | 3.18 | 2.96 | 3.70 | 3.98 | 3.78 | 3.47 | 3.08 | 3.72 | 3.41 | 3.47 | 0.33 |
| n=128 high Total | 48.01 | 51.76 | 50.94 | 51.91 | 57.43 | 52.98 | 56.11 | 52.12 | 54.02 | 56.15 | 53.14 | 2.84 |
| n=128 high — Online setup | 0.107 | 0.118 | 0.101 | 0.097 | 0.128 | 0.116 | 0.103 | 0.120 | 0.109 | 0.102 | 0.11 | 0.01 |
| n=128 high — Component generation and dispersal | 3.63 | 3.24 | 3.80 | 3.26 | 3.76 | 4.05 | 3.68 | 3.92 | 3.87 | 3.99 | 3.72 | 0.28 |
| n=128 high — Candidate construction and certification | 35.16 | 37.58 | 37.34 | 38.64 | 43.55 | 37.88 | 42.11 | 37.58 | 39.57 | 41.21 | 39.06 | 2.55 |
| n=128 high — Aggregate agreement | 2.74 | 2.96 | 2.45 | 2.92 | 2.78 | 2.96 | 3.02 | 3.34 | 2.82 | 3.21 | 2.92 | 0.25 |
| n=128 high — Decision certificate and handoff | 0.327 | 0.353 | 0.307 | 0.253 | 0.311 | 0.310 | 0.356 | 0.310 | 0.331 | 0.343 | 0.32 | 0.03 |
| n=128 high — New-committee aggregate recovery | 3.45 | 4.64 | 4.27 | 4.07 | 4.12 | 4.46 | 3.99 | 4.27 | 4.81 | 4.42 | 4.25 | 0.38 |
| n=128 high — Remaining validation, share exchange and output | 2.60 | 2.87 | 2.67 | 2.67 | 2.78 | 3.20 | 2.85 | 2.58 | 2.51 | 2.87 | 2.76 | 0.20 |

---

## 3. Practical ADKR Phase Timings (s)

| Configuration | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 | Run 6 | Run 7 | Run 8 | Run 9 | Run 10 | Mean | Std Dev |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| n=64 orig Total | 22.39 | 24.44 | 22.76 | 25.63 | 23.99 | 24.55 | 26.22 | 24.90 | 25.74 | 25.31 | 24.59 | 1.26 |
| n=64 orig — Online setup | 0.132 | 0.110 | 0.117 | 0.116 | 0.111 | 0.104 | 0.120 | 0.131 | 0.128 | 0.132 | 0.12 | 0.01 |
| n=64 orig — DXT dealing and APDB dispersal | 1.95 | 1.88 | 1.91 | 1.77 | 2.21 | 1.90 | 2.13 | 1.93 | 2.22 | 1.81 | 1.97 | 0.16 |
| n=64 orig — MVBA | 2.90 | 3.23 | 3.47 | 3.44 | 3.18 | 2.77 | 3.56 | 3.48 | 3.02 | 2.96 | 3.20 | 0.28 |
| n=64 orig — Contributor selection | 0.052 | 0.053 | 0.050 | 0.046 | 0.044 | 0.052 | 0.055 | 0.049 | 0.049 | 0.048 | 0.05 | 0.00 |
| n=64 orig — Selected transcript recovery | 16.36 | 18.16 | 16.06 | 19.24 | 17.38 | 18.67 | 19.24 | 18.34 | 19.28 | 19.18 | 18.19 | 1.21 |
| n=64 orig — Post-recovery partial verification | 0.676 | 0.741 | 0.792 | 0.663 | 0.768 | 0.723 | 0.780 | 0.697 | 0.703 | 0.857 | 0.74 | 0.06 |
| n=64 orig — Aggregation, key derivation and output | 0.325 | 0.270 | 0.356 | 0.351 | 0.300 | 0.328 | 0.337 | 0.273 | 0.341 | 0.320 | 0.32 | 0.03 |
| n=64 high Total | 29.02 | 32.80 | 27.62 | 27.54 | 29.59 | 28.07 | 29.20 | 28.48 | 28.86 | 24.95 | 28.61 | 1.97 |
| n=64 high — Online setup | 0.131 | 0.135 | 0.139 | 0.146 | 0.145 | 0.147 | 0.139 | 0.133 | 0.161 | 0.126 | 0.14 | 0.01 |
| n=64 high — DXT dealing and APDB dispersal | 1.96 | 2.15 | 1.83 | 2.27 | 1.71 | 1.81 | 1.99 | 2.26 | 2.17 | 1.87 | 2.00 | 0.20 |
| n=64 high — MVBA | 4.06 | 3.67 | 3.39 | 3.72 | 3.41 | 3.96 | 3.30 | 3.49 | 3.55 | 3.26 | 3.58 | 0.27 |
| n=64 high — Contributor selection | 0.060 | 0.062 | 0.057 | 0.061 | 0.065 | 0.058 | 0.053 | 0.061 | 0.062 | 0.061 | 0.06 | 0.00 |
| n=64 high — Selected transcript recovery | 21.72 | 25.59 | 21.22 | 20.22 | 23.20 | 21.00 | 22.61 | 21.58 | 21.77 | 18.48 | 21.74 | 1.87 |
| n=64 high — Post-recovery partial verification | 0.861 | 0.960 | 0.783 | 0.860 | 0.807 | 0.864 | 0.861 | 0.739 | 0.935 | 0.931 | 0.86 | 0.07 |
| n=64 high — Aggregation, key derivation and output | 0.225 | 0.233 | 0.201 | 0.268 | 0.249 | 0.230 | 0.246 | 0.215 | 0.212 | 0.222 | 0.23 | 0.02 |
| n=128 orig Total | 58.49 | 50.91 | 57.08 | 51.32 | 53.18 | 51.33 | 51.54 | 51.39 | 43.72 | 52.03 | 52.10 | 3.95 |
| n=128 orig — Online setup | 0.171 | 0.152 | 0.174 | 0.199 | 0.154 | 0.166 | 0.132 | 0.132 | 0.164 | 0.155 | 0.16 | 0.02 |
| n=128 orig — DXT dealing and APDB dispersal | 3.74 | 3.34 | 3.13 | 3.38 | 3.77 | 3.17 | 2.96 | 3.46 | 3.37 | 3.57 | 3.39 | 0.26 |
| n=128 orig — MVBA | 6.76 | 5.85 | 6.47 | 5.35 | 6.26 | 5.65 | 6.20 | 4.92 | 6.43 | 6.02 | 5.99 | 0.56 |
| n=128 orig — Contributor selection | 0.086 | 0.068 | 0.084 | 0.083 | 0.068 | 0.070 | 0.080 | 0.081 | 0.081 | 0.101 | 0.08 | 0.01 |
| n=128 orig — Selected transcript recovery | 44.58 | 38.43 | 44.28 | 39.48 | 40.28 | 39.46 | 39.44 | 39.85 | 30.74 | 39.36 | 39.59 | 3.76 |
| n=128 orig — Post-recovery partial verification | 2.36 | 2.17 | 2.07 | 2.05 | 1.85 | 2.04 | 1.99 | 2.16 | 2.14 | 1.97 | 2.08 | 0.14 |
| n=128 orig — Aggregation, key derivation and output | 0.793 | 0.898 | 0.874 | 0.783 | 0.794 | 0.776 | 0.737 | 0.790 | 0.798 | 0.858 | 0.81 | 0.05 |
| n=128 high Total | 75.33 | 89.00 | 80.87 | 78.44 | 77.60 | 90.18 | 80.42 | 81.70 | 88.29 | 83.79 | 82.56 | 5.12 |
| n=128 high — Online setup | 0.266 | 0.266 | 0.253 | 0.237 | 0.223 | 0.252 | 0.238 | 0.221 | 0.284 | 0.260 | 0.25 | 0.02 |
| n=128 high — DXT dealing and APDB dispersal | 5.26 | 5.17 | 4.69 | 4.57 | 4.46 | 5.38 | 4.74 | 5.32 | 5.32 | 4.58 | 4.95 | 0.37 |
| n=128 high — MVBA | 7.83 | 8.47 | 7.11 | 8.08 | 8.34 | 8.35 | 7.96 | 8.29 | 9.87 | 8.31 | 8.26 | 0.69 |
| n=128 high — Contributor selection | 0.086 | 0.088 | 0.061 | 0.074 | 0.075 | 0.093 | 0.075 | 0.075 | 0.080 | 0.092 | 0.08 | 0.01 |
| n=128 high — Selected transcript recovery | 58.09 | 71.25 | 65.13 | 61.49 | 60.92 | 71.85 | 63.74 | 64.21 | 68.67 | 66.85 | 65.22 | 4.49 |
| n=128 high — Post-recovery partial verification | 3.30 | 3.18 | 3.19 | 3.43 | 3.16 | 3.73 | 3.15 | 3.11 | 3.53 | 3.23 | 3.30 | 0.20 |
| n=128 high — Aggregation, key derivation and output | 0.495 | 0.576 | 0.434 | 0.555 | 0.426 | 0.522 | 0.519 | 0.473 | 0.534 | 0.467 | 0.50 | 0.05 |

---

## 4. Mean

### 4.1 End-to-End Latency (s)

| n | ARL orig | ARL high | Practical orig | Practical high |
|---|---|---|---|---|
| 64 | 23.36 | 25.78 | 24.59 | 28.61 |
| 128 | 48.25 | 53.14 | 52.10 | 82.56 |

### 4.2 ARL-ADKR Phase Timings (s)

| Measurement | n=64 orig | n=64 high | n=128 orig | n=128 high |
|---|---|---|---|---|
| Online setup | 0.07 | 0.08 | 0.10 | 0.11 |
| Component generation and dispersal | 2.10 | 2.32 | 3.38 | 3.72 |
| Candidate construction and certification | 16.12 | 18.43 | 34.26 | 39.06 |
| Aggregate agreement | 1.52 | 1.68 | 2.65 | 2.92 |
| Decision certificate and handoff | 0.16 | 0.18 | 0.29 | 0.32 |
| New-committee aggregate recovery | 2.22 | 2.32 | 4.10 | 4.25 |
| Remaining validation, share exchange and output | 1.17 | 0.77 | 3.47 | 2.76 |
| Total | 23.36 | 25.78 | 48.25 | 53.14 |

### 4.3 Practical ADKR Phase Timings (s)

| Measurement | n=64 orig | n=64 high | n=128 orig | n=128 high |
|---|---|---|---|---|
| Online setup | 0.12 | 0.14 | 0.16 | 0.25 |
| DXT dealing and APDB dispersal | 1.97 | 2.00 | 3.39 | 4.95 |
| MVBA | 3.20 | 3.58 | 5.99 | 8.26 |
| Contributor selection | 0.05 | 0.06 | 0.08 | 0.08 |
| Selected transcript recovery | 18.19 | 21.74 | 39.59 | 65.22 |
| Post-recovery partial verification | 0.74 | 0.86 | 2.08 | 3.30 |
| Aggregation, key derivation and output | 0.32 | 0.23 | 0.81 | 0.50 |
| Total | 24.59 | 28.61 | 52.10 | 82.56 |

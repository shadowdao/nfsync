### nfsync diff

| | Old | New |
|---|---|---|
| Location | `s3://acme/prod/` | `release/` |
| Version | 100 | 101 |
| Environment | `prod` | `prod` |
| Expires | 2026-12-19T04:00:00Z | 2026-12-19T05:00:00Z |

#### Policies

| Policy | Change | Field | Old | New |
|---|---|---|---|---|
| `admin` | changed | ports | `{"tcp":[8443]}` | `{"tcp":[8443,8444]}` |
|  |  | on_failure | `"closed"` | `"open"` |
|  |  | max_staleness |  | `"24h0m0s"` |
| `legacy` | removed | ports | `{"tcp":[2222]}` |  |
|  |  | mode | `"deny_listed"` |  |
|  |  | deny | `["abuse"]` |  |
|  |  | on_failure | `"closed"` |  |
| `public-web` | changed | deny | `["abuse"]` | `["abuse","spamhaus"]` |
| `ssh` | added | ports |  | `{"tcp":[22]}` |
|  |  | mode |  | `"allow_listed"` |
|  |  | allow |  | `["office-vpn"]` |
|  |  | on_failure |  | `"closed"` |

#### Lists

| List | Change | Entries | Added | Removed |
|---|---|---|---|---|
| `abuse` | changed | 2 -> 4 entries | 2 | 0 |
| `office-vpn` | changed | 2 -> 2 entries | 1 | 1 |
| `old-feed` | removed | 1 entry | 0 | 1 |
| `spamhaus` | added | 60 entries | 60 | 0 |

<details><summary><code>abuse</code>: +2 / -0</summary>

```diff
+ 203.0.113.66/32
+ 2001:db8:bad::/48
```

</details>

<details><summary><code>office-vpn</code>: +1 / -1</summary>

```diff
+ 203.0.113.0/25
- 203.0.113.0/24
```

</details>

<details><summary><code>old-feed</code>: +0 / -1</summary>

```diff
- 100.64.0.0/10
```

</details>

<details><summary><code>spamhaus</code>: +60 / -0</summary>

```diff
+ 198.18.0.0/24
+ 198.18.2.0/24
+ 198.18.4.0/24
+ 198.18.6.0/24
+ 198.18.8.0/24
+ 198.18.10.0/24
+ 198.18.12.0/24
+ 198.18.14.0/24
+ 198.18.16.0/24
+ 198.18.18.0/24
+ 198.18.20.0/24
+ 198.18.22.0/24
+ 198.18.24.0/24
+ 198.18.26.0/24
+ 198.18.28.0/24
+ 198.18.30.0/24
+ 198.18.32.0/24
+ 198.18.34.0/24
+ 198.18.36.0/24
+ 198.18.38.0/24
+ 198.18.40.0/24
+ 198.18.42.0/24
+ 198.18.44.0/24
+ 198.18.46.0/24
+ 198.18.48.0/24
+ 198.18.50.0/24
+ 198.18.52.0/24
+ 198.18.54.0/24
+ 198.18.56.0/24
+ 198.18.58.0/24
+ 198.18.60.0/24
+ 198.18.62.0/24
+ 198.18.64.0/24
+ 198.18.66.0/24
+ 198.18.68.0/24
+ 198.18.70.0/24
+ 198.18.72.0/24
+ 198.18.74.0/24
+ 198.18.76.0/24
+ 198.18.78.0/24
+ 198.18.80.0/24
+ 198.18.82.0/24
+ 198.18.84.0/24
+ 198.18.86.0/24
+ 198.18.88.0/24
+ 198.18.90.0/24
+ 198.18.92.0/24
+ 198.18.94.0/24
+ 198.18.96.0/24
+ 198.18.98.0/24
+ ... and 10 more
```

</details>

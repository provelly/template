# SQL 인젝션 탐지 템플릿 모음 (webscanner 전용 포맷)

## 포맷 기준

업로드된 `sqli.yaml` 원본 포맷을 기준으로 제작.
모든 템플릿은 아래 공통 구조를 따릅니다.

```yaml
id: 고유 식별자

info:
  name: 템플릿 이름
  severity: critical | high | medium | low
  description: 설명

definition:
  method: [GET, POST, PUT, PATCH, DELETE]
  position: [query, body, form_field, cookie, header]

payloads:
  - "페이로드1"
  - "페이로드2"

matchers-condition: or | and

matchers:
  - type: word | regex | status | time
    ...
```

---

## 템플릿 전체 목록 (50개)

### 🔴 에러 기반 (Error-Based) — DB별

| 번호 | 파일명 | 대상 DB |
|------|--------|---------|
| 01 | sqli_01_mysql_error.yaml | MySQL |
| 02 | sqli_02_mssql_error.yaml | MSSQL |
| 03 | sqli_03_oracle_error.yaml | Oracle |
| 04 | sqli_04_postgresql_error.yaml | PostgreSQL |
| 05 | sqli_05_sqlite_error.yaml | SQLite |
| 06 | sqli_06_generic_error.yaml | DB 공통 |
| 29 | sqli_29_db2_error.yaml | IBM DB2 |
| 30 | sqli_30_mariadb_error.yaml | MariaDB |
| 35 | sqli_35_sybase_error.yaml | Sybase / SAP ASE |
| 42 | sqli_42_mssql_convert_error.yaml | MSSQL CONVERT() |
| 49 | sqli_49_duplicate_entry_error.yaml | MySQL GROUP BY 에러 |

### 🟡 시간 지연 기반 (Time-Based Blind)

| 번호 | 파일명 | 대상 DB |
|------|--------|---------|
| 07 | sqli_07_mysql_time_blind.yaml | MySQL SLEEP() |
| 08 | sqli_08_mssql_time_blind.yaml | MSSQL WAITFOR |
| 09 | sqli_09_postgresql_time_blind.yaml | PostgreSQL pg_sleep() |
| 10 | sqli_10_oracle_time_blind.yaml | Oracle DBMS_PIPE |
| 41 | sqli_41_mysql_if_time_blind.yaml | MySQL IF+SLEEP 조건부 |

### 🟡 블라인드 (Blind — 에러/지연 없음)

| 번호 | 파일명 | 설명 |
|------|--------|------|
| 11 | sqli_11_boolean_blind.yaml | True/False 응답 차이 |
| 39 | sqli_39_blind_binary_search.yaml | ASCII 이진 탐색 추출 |

### 🔴 UNION 기반 데이터 추출

| 번호 | 파일명 | 설명 |
|------|--------|------|
| 12 | sqli_12_union_column_count.yaml | 컬럼 수 탐지 |
| 13 | sqli_13_union_extract.yaml | DB 버전/사용자 추출 |
| 48 | sqli_48_schema_enumeration.yaml | 테이블/컬럼 열거 |

### 🔴 공격 벡터별 (위치 특화)

| 번호 | 파일명 | 위치 |
|------|--------|------|
| 14 | sqli_14_login_bypass.yaml | 로그인 폼 인증 우회 |
| 15 | sqli_15_header_injection.yaml | HTTP 헤더 |
| 16 | sqli_16_cookie_injection.yaml | Cookie |
| 17 | sqli_17_integer_param.yaml | 정수형 파라미터 |
| 18 | sqli_18_search_like.yaml | 검색/LIKE |
| 19 | sqli_19_orderby_sort.yaml | ORDER BY / 정렬 |
| 20 | sqli_20_pagination_limit.yaml | LIMIT / OFFSET |
| 26 | sqli_26_json_body.yaml | JSON Body (REST API) |
| 27 | sqli_27_put_patch_method.yaml | PUT / PATCH |
| 33 | sqli_33_graphql.yaml | GraphQL |
| 36 | sqli_36_multipart_form.yaml | 파일 업로드 폼 |
| 37 | sqli_37_rest_path_param.yaml | REST URL 경로 |
| 38 | sqli_38_soap_xml.yaml | SOAP / XML API |
| 45 | sqli_45_bulk_mass_assignment.yaml | 대량 할당 API |

### 🔴 고위험 / RCE

| 번호 | 파일명 | 설명 |
|------|--------|------|
| 21 | sqli_21_stacked_queries.yaml | 다중 쿼리 실행 |
| 22 | sqli_22_xml_extractvalue.yaml | MySQL ExtractValue 추출 |
| 23 | sqli_23_mysql_file_read.yaml | LOAD_FILE() 파일 읽기 |
| 34 | sqli_34_mssql_xp_cmdshell.yaml | xp_cmdshell RCE |
| 43 | sqli_43_postgresql_copy.yaml | COPY 파일 R/W |
| 46 | sqli_46_oracle_utl_http.yaml | UTL_HTTP OOB |
| 47 | sqli_47_mysql_outfile_webshell.yaml | INTO OUTFILE 웹쉘 |

### 🟠 우회 기법

| 번호 | 파일명 | 설명 |
|------|--------|------|
| 24 | sqli_24_waf_bypass.yaml | 인라인 주석·대소문자 |
| 44 | sqli_44_double_encoding_bypass.yaml | 이중 URL 인코딩 |

### 🟠 특수 공격 기법

| 번호 | 파일명 | 설명 |
|------|--------|------|
| 25 | sqli_25_second_order.yaml | 2차(저장형) 인젝션 |
| 28 | sqli_28_subquery.yaml | 서브쿼리 기반 |
| 31 | sqli_31_orm_hql.yaml | ORM / HQL (Hibernate) |
| 32 | sqli_32_nosql_mongodb.yaml | NoSQL MongoDB |
| 40 | sqli_40_truncation_attack.yaml | SQL 절단 공격 |

### 🔵 종합 스캔

| 번호 | 파일명 | 설명 |
|------|--------|------|
| 50 | sqli_50_comprehensive_fast_scan.yaml | 전체 통합 빠른 스캔 |

---

## 탐지 방식 (matchers) 설명

| 타입 | 설명 |
|------|------|
| `type: word` | 응답 본문에 특정 문자열 포함 여부 |
| `type: regex` | 정규식 패턴 매칭 |
| `type: status` | HTTP 응답 상태 코드 |
| `type: time` | 응답 시간 지연 (delay: 초) |

---

## 권장 스캔 순서

```
1. sqli_50_comprehensive_fast_scan   ← 빠른 초기 스캔
2. sqli_06_generic_error             ← DB 무관 에러 확인
3. DB별 에러 템플릿 (01~05, 29~30)  ← DB 식별 후 특화 스캔
4. 시간 지연 템플릿 (07~10, 41)     ← 에러 없는 경우
5. UNION 기반 (12, 13, 48)          ← 데이터 추출 가능 여부
6. 고위험 템플릿 (34, 47 등)        ← RCE 가능 여부
```

---

> ⚠️ 반드시 **허가된 시스템·범위 내**에서만 사용하십시오.

WITH audit_targets AS (
  SELECT *
  FROM (
    VALUES
      ('iam'::text, 'users'::text, 'display_name_encrypted'::text, 'display_name_key_version'::text),
      ('crm'::text, 'customers'::text, 'display_name_encrypted'::text, 'display_name_key_version'::text)
  ) AS configured_targets (
    schema_name,
    table_name,
    encrypted_column_name,
    key_version_column_name
  )
),
relation_metadata AS (
  SELECT
    target.schema_name,
    target.table_name,
    target.encrypted_column_name,
    target.key_version_column_name,
    namespace.oid AS namespace_oid,
    relation.oid AS relation_oid,
    relation.relkind,
    relation.oid IS NOT NULL AND relation.relkind IN ('r', 'p') AS table_exists
  FROM audit_targets AS target
  LEFT JOIN pg_catalog.pg_namespace AS namespace
    ON namespace.nspname = target.schema_name
  LEFT JOIN pg_catalog.pg_class AS relation
    ON relation.relnamespace = namespace.oid
   AND relation.relname = target.table_name
   AND relation.relkind IN ('r', 'p', 'v', 'm', 'f')
),
column_metadata AS (
  SELECT
    relation.schema_name,
    relation.table_name,
    relation.encrypted_column_name,
    relation.key_version_column_name,
    relation.relkind,
    relation.table_exists,
    encrypted_column.attnum IS NOT NULL AS encrypted_column_exists,
    CASE
      WHEN encrypted_column.attnum IS NULL THEN NULL
      ELSE pg_catalog.format_type(encrypted_column.atttypid, encrypted_column.atttypmod)
    END AS encrypted_column_data_type,
    encrypted_type.typname AS encrypted_column_internal_type,
    encrypted_column.attnotnull AS encrypted_column_not_null,
    key_version_column.attnum IS NOT NULL AS key_version_column_exists,
    CASE
      WHEN key_version_column.attnum IS NULL THEN NULL
      ELSE pg_catalog.format_type(key_version_column.atttypid, key_version_column.atttypmod)
    END AS key_version_column_data_type,
    key_version_type.typname AS key_version_column_internal_type,
    key_version_column.attnotnull AS key_version_column_not_null
  FROM relation_metadata AS relation
  LEFT JOIN pg_catalog.pg_attribute AS encrypted_column
    ON encrypted_column.attrelid = relation.relation_oid
   AND encrypted_column.attname = relation.encrypted_column_name
   AND encrypted_column.attnum > 0
   AND NOT encrypted_column.attisdropped
  LEFT JOIN pg_catalog.pg_type AS encrypted_type
    ON encrypted_type.oid = encrypted_column.atttypid
  LEFT JOIN pg_catalog.pg_attribute AS key_version_column
    ON key_version_column.attrelid = relation.relation_oid
   AND key_version_column.attname = relation.key_version_column_name
   AND key_version_column.attnum > 0
   AND NOT key_version_column.attisdropped
  LEFT JOIN pg_catalog.pg_type AS key_version_type
    ON key_version_type.oid = key_version_column.atttypid
),
audit_readiness AS (
  SELECT
    metadata.*,
    metadata.table_exists
      AND metadata.encrypted_column_exists
      AND metadata.key_version_column_exists
      AND metadata.encrypted_column_internal_type = 'bytea'
      AND metadata.key_version_column_internal_type = 'int4' AS audit_ready,
    CASE
      WHEN NOT metadata.table_exists THEN 'MISSING_TABLE'
      WHEN NOT metadata.encrypted_column_exists THEN 'MISSING_ENCRYPTED_COLUMN'
      WHEN NOT metadata.key_version_column_exists THEN 'MISSING_KEY_VERSION_COLUMN'
      WHEN metadata.encrypted_column_internal_type <> 'bytea' THEN 'ENCRYPTED_COLUMN_TYPE_MISMATCH'
      WHEN metadata.key_version_column_internal_type <> 'int4' THEN 'KEY_VERSION_COLUMN_TYPE_MISMATCH'
      WHEN metadata.encrypted_column_not_null IS NOT TRUE THEN 'ENCRYPTED_COLUMN_NULLABILITY_MISMATCH'
      WHEN metadata.key_version_column_not_null IS NOT TRUE THEN 'KEY_VERSION_COLUMN_NULLABILITY_MISMATCH'
      ELSE 'AUDITED'
    END AS audit_status
  FROM column_metadata AS metadata
),
audit_xml AS (
  SELECT
    readiness.*,
    CASE
      WHEN readiness.audit_ready THEN
        pg_catalog.query_to_xml(
          pg_catalog.format(
            '
              SELECT
                count(*)::bigint AS total_rows,
                count(%3$I)::bigint AS encrypted_non_null_count,
                count(*) FILTER (WHERE %3$I IS NULL)::bigint AS encrypted_null_count,
                count(%4$I)::bigint AS key_version_non_null_count,
                count(*) FILTER (WHERE %4$I IS NULL)::bigint AS key_version_null_count,
                count(*) FILTER (WHERE %4$I > 0)::bigint AS positive_key_version_count,
                min(pg_catalog.octet_length(%3$I)) FILTER (WHERE %3$I IS NOT NULL) AS minimum_ciphertext_bytes,
                max(pg_catalog.octet_length(%3$I)) FILTER (WHERE %3$I IS NOT NULL) AS maximum_ciphertext_bytes,
                count(*) FILTER (
                  WHERE %3$I IS NOT NULL
                    AND pg_catalog.octet_length(%3$I) >= 12
                )::bigint AS iv_or_nonce_length_candidate_count,
                count(*) FILTER (
                  WHERE %3$I IS NOT NULL
                    AND pg_catalog.octet_length(%3$I) >= 28
                )::bigint AS authentication_tag_length_candidate_count,
                count(*) FILTER (
                  WHERE %3$I IS NOT NULL
                    AND pg_catalog.octet_length(%3$I) >= 29
                    AND %4$I > 0
                )::bigint AS possible_existing_aes256_gcm_ciphertext_count,
                count(*) FILTER (
                  WHERE (%3$I IS NOT NULL OR %4$I IS NOT NULL)
                    AND (
                      %3$I IS NULL
                      OR %4$I IS NULL
                      OR %4$I <= 0
                      OR pg_catalog.octet_length(%3$I) < 29
                    )
                )::bigint AS incomplete_encryption_component_count,
                count(*) FILTER (
                  WHERE (%3$I IS NULL) <> (%4$I IS NULL)
                )::bigint AS ciphertext_version_pair_mismatch_count,
                count(*) FILTER (
                  WHERE %3$I IS NOT NULL
                    AND pg_catalog.octet_length(%3$I) < 28
                )::bigint AS malformed_gcm_envelope_count,
                (
                  count(*) FILTER (
                    WHERE %3$I IS NOT NULL
                      AND pg_catalog.octet_length(%3$I) >= 12
                  ) > 0
                ) AS iv_or_nonce_presence_by_length,
                (
                  count(*) FILTER (
                    WHERE %3$I IS NOT NULL
                      AND pg_catalog.octet_length(%3$I) >= 28
                  ) > 0
                ) AS authentication_tag_presence_by_length,
                (
                  count(*) FILTER (
                    WHERE %3$I IS NOT NULL
                      AND pg_catalog.octet_length(%3$I) >= 29
                      AND %4$I > 0
                  ) > 0
                ) AS possible_existing_aes256_gcm_ciphertext_present,
                min(%4$I) FILTER (WHERE %4$I IS NOT NULL) AS minimum_key_version,
                max(%4$I) FILTER (WHERE %4$I IS NOT NULL) AS maximum_key_version,
                count(DISTINCT %4$I) FILTER (WHERE %4$I IS NOT NULL)::bigint AS distinct_key_version_count,
                COALESCE(
                  (
                    SELECT pg_catalog.jsonb_object_agg(
                      version_rows.key_version::text,
                      version_rows.row_count
                      ORDER BY version_rows.key_version
                    )
                    FROM (
                      SELECT
                        %4$I AS key_version,
                        count(*)::bigint AS row_count
                      FROM %1$I.%2$I
                      WHERE %4$I IS NOT NULL
                      GROUP BY %4$I
                    ) AS version_rows
                  ),
                  ''{}''::jsonb
                )::text AS key_version_aggregate
              FROM %1$I.%2$I
            ',
            readiness.schema_name,
            readiness.table_name,
            readiness.encrypted_column_name,
            readiness.key_version_column_name
          ),
          false,
          false,
          ''
        )
      ELSE NULL::xml
    END AS aggregate_xml
  FROM audit_readiness AS readiness
),
parsed_audit AS (
  SELECT
    audit.schema_name,
    audit.table_name,
    audit.encrypted_column_name,
    audit.key_version_column_name,
    audit.table_exists,
    audit.encrypted_column_exists,
    audit.encrypted_column_data_type,
    audit.encrypted_column_not_null,
    audit.key_version_column_exists,
    audit.key_version_column_data_type,
    audit.key_version_column_not_null,
    audit.audit_ready,
    audit.audit_status,
    12::integer AS expected_iv_or_nonce_bytes,
    16::integer AS expected_authentication_tag_bytes,
    28::integer AS adapter_envelope_minimum_bytes,
    29::integer AS repository_ciphertext_minimum_bytes,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/total_rows/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS total_rows,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/encrypted_non_null_count/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS encrypted_non_null_count,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/encrypted_null_count/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS encrypted_null_count,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/key_version_non_null_count/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS key_version_non_null_count,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/key_version_null_count/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS key_version_null_count,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/positive_key_version_count/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS positive_key_version_count,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/minimum_ciphertext_bytes/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::integer AS minimum_ciphertext_bytes,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/maximum_ciphertext_bytes/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::integer AS maximum_ciphertext_bytes,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/iv_or_nonce_length_candidate_count/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS iv_or_nonce_length_candidate_count,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/authentication_tag_length_candidate_count/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS authentication_tag_length_candidate_count,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/possible_existing_aes256_gcm_ciphertext_count/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS possible_existing_aes256_gcm_ciphertext_count,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/incomplete_encryption_component_count/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS incomplete_encryption_component_count,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/ciphertext_version_pair_mismatch_count/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS ciphertext_version_pair_mismatch_count,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/malformed_gcm_envelope_count/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS malformed_gcm_envelope_count,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/iv_or_nonce_presence_by_length/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::boolean AS iv_or_nonce_presence_by_length,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/authentication_tag_presence_by_length/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::boolean AS authentication_tag_presence_by_length,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/possible_existing_aes256_gcm_ciphertext_present/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::boolean AS possible_existing_aes256_gcm_ciphertext_present,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/minimum_key_version/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS minimum_key_version,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/maximum_key_version/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS maximum_key_version,
    NULLIF(
      pg_catalog.array_to_string(
        pg_catalog.xpath('/table/row/distinct_key_version_count/text()', audit.aggregate_xml),
        ''
      ),
      ''
    )::bigint AS distinct_key_version_count,
    COALESCE(
      NULLIF(
        pg_catalog.array_to_string(
          pg_catalog.xpath('/table/row/key_version_aggregate/text()', audit.aggregate_xml),
          ''
        ),
        ''
      ),
      CASE WHEN audit.audit_ready THEN '{}' ELSE NULL END
    ) AS key_version_aggregate
  FROM audit_xml AS audit
)
SELECT
  schema_name,
  table_name,
  encrypted_column_name,
  key_version_column_name,
  table_exists,
  encrypted_column_exists,
  encrypted_column_data_type,
  encrypted_column_not_null,
  key_version_column_exists,
  key_version_column_data_type,
  key_version_column_not_null,
  audit_ready,
  audit_status,
  expected_iv_or_nonce_bytes,
  expected_authentication_tag_bytes,
  adapter_envelope_minimum_bytes,
  repository_ciphertext_minimum_bytes,
  total_rows,
  encrypted_non_null_count,
  encrypted_null_count,
  key_version_non_null_count,
  key_version_null_count,
  positive_key_version_count,
  minimum_ciphertext_bytes,
  maximum_ciphertext_bytes,
  iv_or_nonce_length_candidate_count,
  authentication_tag_length_candidate_count,
  possible_existing_aes256_gcm_ciphertext_count,
  incomplete_encryption_component_count,
  ciphertext_version_pair_mismatch_count,
  malformed_gcm_envelope_count,
  iv_or_nonce_presence_by_length,
  authentication_tag_presence_by_length,
  possible_existing_aes256_gcm_ciphertext_present,
  minimum_key_version,
  maximum_key_version,
  distinct_key_version_count,
  key_version_aggregate
FROM parsed_audit
ORDER BY schema_name, table_name;

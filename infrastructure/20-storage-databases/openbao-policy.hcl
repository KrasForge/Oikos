# Added to the OpenBao role `external-secrets`, next to its read access: lets PushSecret store the
# generated keys (keys.yaml). Nothing outside infra/oikos becomes writable, and nothing is deletable.
path "secret/data/infra/oikos/*" {
  capabilities = ["create", "read", "update"]
}
path "secret/metadata/infra/oikos/*" {
  capabilities = ["create", "read", "update"]
}

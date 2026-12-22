# Second policy of the OpenBao role `external-secrets`, next to its read access: lets PushSecret
# store the generated keys (keys.yaml). Nothing outside infra/oikos becomes writable, and nothing
# can be deleted.
path "secret/data/infra/oikos/*" {
  capabilities = ["create", "read", "update"]
}
path "secret/metadata/infra/oikos/*" {
  capabilities = ["create", "read", "update"]
}

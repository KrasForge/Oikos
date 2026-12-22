# What the cluster may read from OpenBao: the suite's provider keys and its own infrastructure
# secrets. Desktop secrets and everything else under infra/ stay out of reach.
path "secret/data/apis/*" {
  capabilities = ["read"]
}
path "secret/data/infra/oikos/*" {
  capabilities = ["read"]
}

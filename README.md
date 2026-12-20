# Oikos

Infrastructure code for running [Noesis](https://github.com/KrasForge/Noesis) and Metron on a cluster.

**Status: a parts store, not a platform.** Today both run with Docker Compose on one server. Oikos starts when there
is hardware for it: its design asks for at least 16 CPU cores and 64 GB of memory.

`imported/` holds the infrastructure code moved from Noesis, kept for reuse: Kubernetes manifests, Ansible, Terraform
(AWS), Docker files, monitoring and scripts. None of it is tested here, and the READMEs inside describe the old
layout. `imported/PROVENANCE.tsv` says where each file came from.

Every password and key in these files is a placeholder (`REPLACE_WITH_…`, `CHANGE_ME`). Use a secret store instead of
filling them in.

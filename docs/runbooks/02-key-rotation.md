# Key rotation

- **Leaf certificates** renew by themselves every two days.
- **Intermediate CA** renews 30 days before its 90 days end. Forced: `cmctl renew -n cert-manager oikos-internal-ca`.
- **Root CA.** Create the new root offline, publish old and new together in the `oikos-internal-ca`
  bundle, replace the secret `oikos-root-ca`, renew the intermediate, wait for all leaves to
  renew, then remove the old root from the bundle.
- **Age key.** Add the new recipient to `.sops.yaml`, run `sops updatekeys` on every encrypted
  file, commit, then remove the old recipient the same way.
- **Application secrets.** Change them in OpenBao; External Secrets follows within an hour.
  Pods read environment variables only at start, so restart them.

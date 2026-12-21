# Experimental Free Transfert artifact actions

Standard tier: 1, 2 or 7 days, 10 GB. Terms: https://transfert.free.fr/data/CGU_FREE_TRANSFERT_080223.pdf
 
```yaml
- uses: ./free-artifact-actions/upload
  id: upload
  with:
    path: build.tar.gz
    password: ${{ secrets.ARTIFACT_PASSWORD }}
    retention-days: '1'
```

Outputs: transfer-url (share page), sha256 (uploaded ciphertext), size. To download, obtain the direct HTTPS file URL through an authorized mechanism; supply it with the trusted digest and same password:

```yaml
- uses: ./free-artifact-actions/download
  with:
    url: ${{ inputs.direct_url }}
    sha256: ${{ inputs.sha256 }}
    path: build.tar.gz
    password: ${{ secrets.ARTIFACT_PASSWORD }}
```

Use a high-entropy secret, never expose it to untrusted PRs. Encryption is chunked AES-256-GCM with scrypt-derived key and random salt, authenticated record ordering and end marker. Format is custom and not independently audited. Explicit plaintext opt-out requires plaintext: 'true' on both actions. Transfer links are bearer links; do not publish them for private artifacts. No archive extraction is performed. Direct URLs must be trusted, not arbitrary user input. HTTP redirects are refused. Retries cover transient GET/part PUT failures before response; interrupted download bodies fail closed and require rerun. Creation and validation are not blindly retried to avoid duplicate transfers. Dependencies use version ranges; pin and audit before production. Run tests with python -m unittest discover -s tests -v.

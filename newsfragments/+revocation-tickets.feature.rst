Added opt-in revocation tickets to ``keyrings.alt.file.EncryptedKeyring``.
Constructed with ``revocation_tickets=True``, the keyring gains
``issue_revocation(service, username, check)``, which verifies the stored
password with a caller-supplied check and returns a ticket for exactly that
version of the key, and ``apply_revocation(ticket)``, which another process
can use to delete that version atomically, provided it has not changed since.

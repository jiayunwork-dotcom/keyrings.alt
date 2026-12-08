Added an opt-in atomic multipart mode to
``keyrings.alt.multi.MultipartKeyringWrapper`` via ``atomic_parts=True``.
In this mode every password is replaced as a whole behind an encrypted
manifest: readers only ever see a complete previous or new version, a failed
or interrupted update keeps the previous version readable, and multipart
records share the keyring file with records written directly on the
``EncryptedKeyring`` backend while remaining mutually invisible. The mode
requires an ``EncryptedKeyring`` constructed with ``revocation_tickets=True``
on an absolute ``file_path`` shared by every process, and
``max_password_size`` must be a positive integer.

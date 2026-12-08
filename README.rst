.. image:: https://img.shields.io/pypi/v/keyrings.alt.svg
   :target: https://pypi.org/project/keyrings.alt

.. image:: https://img.shields.io/pypi/pyversions/keyrings.alt.svg

.. image:: https://github.com/jaraco/keyrings.alt/actions/workflows/main.yml/badge.svg
   :target: https://github.com/jaraco/keyrings.alt/actions?query=workflow%3A%22tests%22
   :alt: tests

.. image:: https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/charliermarsh/ruff/main/assets/badge/v2.json
    :target: https://github.com/astral-sh/ruff
    :alt: Ruff

.. .. image:: https://readthedocs.org/projects/PROJECT_RTD/badge/?version=latest
..    :target: https://PROJECT_RTD.readthedocs.io/en/latest/?badge=latest

.. image:: https://img.shields.io/badge/skeleton-2024-informational
   :target: https://blog.jaraco.com/skeleton

.. image:: https://tidelift.com/badges/package/pypi/keyrings.alt
   :target: https://tidelift.com/subscription/pkg/pypi-keyrings.alt?utm_source=pypi-keyrings.alt&utm_medium=readme

Alternate keyring backend implementations for use with the
`keyring package <https://pypi.python.org/pypi/keyring>`_.

Keyrings in this package may have security risks or other implications. These
backends were extracted from the main keyring project to
make them available for those who wish to employ them, but are
discouraged for general production use. Include this module and use its
backends at your own risk.

For example, the PlaintextKeyring stores passwords in plain text on the file
system, defeating the intended purpose of this library to encourage best
practices for security.

Revocation tickets
==================

``keyrings.alt.file.EncryptedKeyring`` supports an opt-in revocation ticket
workflow for the case where one process (for example an ops verification job)
decides that a stored password must be removed, while another process performs
the removal some time later. Construct the keyring with
``revocation_tickets=True`` in every process that takes part, and point all of
them at the same absolute ``file_path`` (the coordination relies on
``fcntl.flock`` and targets a local Linux keyring file)::

    from keyrings.alt.file import EncryptedKeyring

    KEYRING = '/home/ops/.local/share/python_keyring/crypted_pass.cfg'

Verification process — check the currently stored password and, if it must be
revoked, obtain a ticket::

    ring = EncryptedKeyring(revocation_tickets=True)
    ring.file_path = KEYRING

    def compromised(password):
        return password in known_leaked_passwords

    ticket = ring.issue_revocation('my-service', 'alice', compromised)
    if ticket is not None:
        hand_to_cleanup_process(ticket)  # e.g. a queue or a file

``issue_revocation`` calls ``compromised`` once with the current password. It
returns ``None`` (and issues no ticket) when the key does not exist or the
check returns ``False``. Issuing a ticket never changes the stored password,
and other processes can keep reading, writing, and deleting the key while the
check runs.

Cleanup process — possibly much later, re-opening the same keyring file::

    ring = EncryptedKeyring(revocation_tickets=True)
    ring.file_path = KEYRING

    if ring.apply_revocation(ticket):
        print('password removed')
    else:
        print('nothing to do: key already gone, replaced, or ticket used')

``apply_revocation`` deletes the key only if it is still exactly the version
the ticket was issued for; every successful ``set_password`` (even re-writing
the same password) counts as a new version and invalidates outstanding
tickets, so a newer password written in the meantime is never deleted. A
ticket that is not a string, was altered, or belongs to a different keyring
raises ``ValueError``. Tickets are bound to the keyring that issued them and
carry no plaintext password. With the default ``revocation_tickets=False``
both methods raise ``ValueError`` and all other operations are unchanged.

For Enterprise
==============

Available as part of the Tidelift Subscription.

This project and the maintainers of thousands of other packages are working with Tidelift to deliver one enterprise subscription that covers all of the open source you use.

`Learn more <https://tidelift.com/subscription/pkg/pypi-keyrings.alt?utm_source=pypi-keyrings.alt&utm_medium=referral&utm_campaign=github>`_.

"""KSeF (Krajowy System e-Faktur, API 2.0) integration - test environment only.

* ``fa3``    - turns an issued invoice into an FA(3) XML document and validates it offline;
* ``crypto`` - invoice encryption and the XAdES-signed login request;
* ``client`` - the HTTPS client, pinned to one host from a fixed list;
* ``worker`` - the separate process that sends queued invoices and collects the results.

The HTTP API never talks to KSeF: it only queues a document in the database. Outbound network
access is therefore needed by the worker alone (see docs/RAPORT.md, section 6.2).
"""

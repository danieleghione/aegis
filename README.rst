Aegis
=====

.. image:: assets/logo/aegis-horizontal.svg
   :alt: Aegis
   :width: 360

Aegis is a self-hosted DevSecOps platform delivered as containers: Git hosting, OCI registry,
CI runners, GitOps delivery to Kubernetes, a security centre, policy gates and a tamper-evident
audit trail, behind a single web console, CLI and API.

Aegis è una piattaforma DevSecOps in container: repository Git, registry OCI, pipeline CI,
rilasci su Kubernetes, centro sicurezza, regole di rilascio e audit a prova di manomissione,
con un'unica console web, una CLI e una API.

Quick start
-----------

Docker Compose::

    docker compose -f compose.release.yml up -d

Then open ``https://<host>/ui/`` and complete the first-run setup in the browser.

Kubernetes::

    kubectl create namespace aegis
    kubectl apply -f deploy/k8s/network-loadbalancer.yaml   # or network-nodeport.yaml
    kubectl apply -f deploy/k8s/aegis.yaml

Documentation
-------------

The full documentation (installation on Docker Compose and Kubernetes, configuration,
security model, demo video) is in the project wiki:
https://github.com/danieleghione/aegis/wiki

Repository layout
-----------------

* ``aegis/`` – application (API, web console, runner, agent)
* ``deploy/`` – Kubernetes manifests, reverse-proxy configuration
* ``assets/logo/`` – project logo (SVG)
* ``compose.release.yml`` – installation from the published image
* ``Dockerfile`` – image build

License
-------

Apache License 2.0, see ``LICENSE``.

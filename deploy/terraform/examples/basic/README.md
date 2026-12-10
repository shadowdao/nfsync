# Example: nfsync proxy behind an NLB (basic)

**An example, not a production setup.** It creates everything it needs in one account and region:

- a VPC with two public subnets (the NLB) and two private subnets (proxy hosts, test backend), no
  NAT gateway;
- an S3 bucket for the signed manifest (`force_destroy = true`, so `terraform destroy` removes it
  with its contents);
- the [nfsync-proxy module](../../modules/nfsync-proxy): internet-facing NLB on port 80, two
  `t4g.small` proxy hosts from your AMI, S3 gateway endpoint;
- optionally (`create_test_backend`, default on) a `t4g.nano` test backend in a private subnet:
  `:8080` plain HTTP (python `http.server`), `:8081` an HTTP echo that expects a PROXY v2 header
  and answers `client=<address in the header>`;
- optionally (`create_debug_endpoints`) the `ssm`, `ssmmessages` and `ec2messages` interface
  endpoints, so you can run commands on the hosts (`aws ssm send-command`) without NAT. They cost
  per hour and AZ; leave them off unless you need them.

Rough cost while it runs (us-east-1, on-demand): two t4g.small + one t4g.nano + NLB ≈ $0.06/hour,
plus ≈ $0.06/hour with the debug endpoints. Destroy it when you're done.

## Steps

1. Build the AMI ([packaging/packer](../../../../packaging/packer/README.md)). The build instance
   needs a public subnet; without a default VPC, create this example's network first and use one of
   its public subnets:

   ```sh
   terraform init
   terraform apply -var-file=my.tfvars -target=aws_route_table_association.public -target=aws_route_table_association.private
   terraform output public_subnet_ids     # → packer -var vpc_id=... -var subnet_id=...
   ```

2. A signing key: `nfsync keygen --key-id example-1 --out example-1.pem`.

3. `my.tfvars`:

   ```hcl
   ami_id               = "ami-0123456789abcdef0"            # arm64 for t4g
   allowed_client_cidrs = ["203.0.113.7/32"]                # your address: curl https://checkip.amazonaws.com
   signing_public_keys  = [{ key_id = "example-1", public_key = "<printed by keygen>" }]
   ```

   `terraform apply -var-file=my.tfvars`. The hosts boot, apply the baseline and wait for a
   manifest; the targets stay unhealthy (the proxy's `/healthz` on port 9181 answers 503: no
   config from the agent yet) until one is published.

4. Publish a manifest. A project directory:

   ```
   project/nfsync.project.json
   project/lists/clients.txt      # your address, e.g. 203.0.113.7/32
   project/lists/blocked.txt      # e.g. 192.0.2.1/32
   ```

   ```json
   {
     "environment": "example-proxy",
     "expires_in": "48h",
     "policies": [
       { "name": "web-clients", "ports": { "tcp": [80] }, "mode": "allow_listed",
         "allow": ["clients"], "deny": ["blocked"] }
     ],
     "lists": {
       "clients": { "file": "lists/clients.txt" },
       "blocked": { "file": "lists/blocked.txt" }
     },
     "proxy": {
       "listeners": [ { "name": "web", "port": 80, "backend": "app" } ],
       "backends": [ { "name": "app", "servers": [ { "name": "b1", "address": "<backend_private_ip>:8080" } ] } ]
     }
   }
   ```

   ```sh
   terraform output -raw agent_config_json > agent.json
   nfsync build project --out release --sign-key example-1.pem --agent-config agent.json
   nfsync publish release --dest "$(terraform output -raw source_url)" --agent-config agent.json
   ```

5. Within about a minute both targets are healthy and
   `curl http://$(terraform output -raw nlb_dns_name)/` answers from the backend.

Things to try:

- Put your address into `blocked.txt`, build and publish: within one pull interval (20 s here) your
  connections are dropped by nftables on every host. Remove it again and they work.
- Point the backend at `:8081` with `"send_proxy_v2": true`: the answer shows
  `client=<your address>`, which the proxy only knows because the NLB preserved it.
- Set `client_ip_mode = "proxy_protocol_v2"`, change the manifest as in
  [Option B](../../../../docs/aws-nlb-proxy.md#option-b-proxy-protocol-v2) (`accept_proxy` and
  `allow`/`deny` on the listener, the policy on port 80 admitting only the `nlb_subnet_cidrs`
  output) and apply: the health check stays the same, and the proxy filters on the address in the
  PROXY header.
- With `create_debug_endpoints`, keep a connection open (`nc <nlb_dns_name> 80`) and run
  `systemctl reload nfsync-proxy` on the hosts: the connection stays up and the targets stay
  healthy. `systemctl restart nfsync-proxy`
  instead takes the target out for a while (see
  [Upgrades, restarts and the stop grace](../../../../docs/aws-nlb-proxy.md#upgrades-restarts-and-the-stop-grace)).
- Change `ami_id` or the signing keys and apply: the ASG replaces the hosts one by one.

`terraform destroy -var-file=my.tfvars` removes everything, including the bucket's contents.

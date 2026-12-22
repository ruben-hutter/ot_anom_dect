{
  # Reproducible dev environment for the ot-anom project (Modbus TCP OT anomaly
  # detection). Enter with direnv (`direnv allow`) or `nix develop`.
  #
  # Design notes:
  # - The analysis language is not decided yet; the pinned python stack below
  #   (numpy/pandas/scikit-learn/matplotlib) is the default starting point.
  #   pymodbus is included so the host can also act as a Modbus master against
  #   the lab (and later replay/inject traffic). Add packages here instead of
  #   pip-installing ad hoc.
  # - just orchestrates the lab (lab/justfile).
  # - Version pins travel with flake.lock (committed) => reproducible.

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.05";
    # containerlab from upstream's own flake (nixos-25.05 is stuck on 0.67.0),
    # pinned to the release the host's setuid-root binary runs so both serve
    # the same version. Bump the tag together with flake.lock:
    # `nix flake update containerlab`.
    containerlab.url = "github:srl-labs/containerlab/v0.83.0";
  };

  outputs = { self, nixpkgs, containerlab }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: builtins.listToAttrs
        (map (s: { name = s; value = f s; }) systems);
    in
    {
      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          # The shell's own containerlab: the fallback that makes a fresh
          # server self-sufficient (works as root, or after a one-time setuid
          # copy — see the shellHook) and, via the pin above, stays at the
          # version of the host's setuid-root binary.
          clabBin = containerlab.packages.${system}.default;
          # containerlab's deploy/destroy refuse to run unless the effective
          # UID is 0 or the binary is setuid-root ("this containerlab command
          # requires root privileges or root via SUID"). The Nix store is
          # read-only and cannot carry the setuid bit, so the flake can ship
          # containerlab but cannot empower it. Both command names therefore
          # share one shim (`clab` because lab/justfile invokes it,
          # `containerlab` for the long name) that routes three ways:
          #   1. the first setuid-root `containerlab` on PATH — typically the
          #      host's /usr/bin/containerlab (4755); the shim skips itself
          #      and the flake binary (neither is setuid);
          #   2. else the flake binary: enough for root (servers) and for
          #      root-less subcommands such as `clab version` anywhere;
          #   3. if neither applies (non-root, no setuid binary) containerlab
          #      itself stops with its root error — the shellHook prints the
          #      one-time fix.
          clabDispatchBody = ''
            while IFS= read -r b; do
              [ -u "$b" ] && exec "$b" "$@"
            done < <(type -aP containerlab)
            exec ${clabBin}/bin/containerlab "$@"
          '';
          clabShim = pkgs.writeShellScriptBin "clab" clabDispatchBody;
          containerlabShim = pkgs.writeShellScriptBin "containerlab" clabDispatchBody;
          py = pkgs.python312.withPackages (ps: with ps; [
            numpy
            pandas
            scikit-learn
            matplotlib
            pymodbus             # Modbus TCP client for poking/replaying lab traffic
            # later, when needed: ps.jupyterlab ps.seaborn ps.plotly
          ]);
        in
        {
          default = pkgs.mkShell {
            packages = [
              py
              pkgs.just             # lab orchestration (lab/justfile)
              pkgs.wireshark-cli    # tshark, pcap inspection from the host
              clabShim              # `clab` -> setuid containerlab on PATH, else the flake binary (see above)
              containerlabShim      # ... same shim under the long name
              clabBin               # the flake binary itself, after the shims that dispatch to it
            ];
            shellHook = ''
              echo "ot-anom dev shell: python312 (+pandas/sklearn/pymodbus), just, tshark, clab"
              echo "lab: cd lab && just --list   (containerlab + docker; container names clab-ot-anom-*)"
              # Non-root and no setuid-root containerlab on PATH (a fresh
              # server): say what to do once per machine. Bash builtins only
              # ($EUID, type, [) so the hook also works on a minimal PATH.
              if [ "$EUID" != 0 ] && ! (
                while IFS= read -r b; do [ -u "$b" ] && exit 0; done < <(type -aP containerlab)
                exit 1
              ); then
                echo "clab deploys need root: once per machine run sudo install -o root -g root -m 4755 ${clabBin}/bin/containerlab /usr/local/bin/containerlab (then reopen the shell), or run as root/sudo"
              fi
            '';
          };
        });
    };
}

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
    # containerlab from upstream's own flake: nixos-25.05 is stuck on 0.67.0,
    # but the VS Code Containerlab extension (0.28.x) needs >= 0.68 for
    # `deploy --cleanup`, `start`/`stop`, `events` etc. and mis-resolves the
    # old binary from direnv PATH. Pin the latest release tag; bump with
    # `nix flake lock --update-input containerlab`.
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
          # clab hard-requires root or SUID on this host (deploying as a
          # plain docker-group user is rejected: "This containerlab command
          # requires root privileges or root via SUID"). The nix store is
          # read-only, so the flake's own binary cannot carry the setuid
          # bit; hosts typically provide a setuid-root binary instead
          # (here: /usr/bin/containerlab). Both command names below are
          # dispatchers: exec the first setuid `containerlab` on PATH, and
          # fall back to the flake-pinned upstream binary if none exists.
          # Two dispatchers because tools resolve different names from
          # PATH: the lab invokes `clab`, while the VS Code Containerlab
          # extension resolves `containerlab` — both must end up on the
          # same root-capable binary (version parity matters: extension
          # 0.28.x needs clab >= 0.68, nixpkgs 25.05 ships 0.67).
          clabBin = containerlab.packages.${system}.default;
          clabDispatchBody = ''
            while IFS= read -r b; do
              [ -u "$b" ] && exec "$b" "$@"
            done < <(type -aP containerlab)
            exec ${clabBin}/bin/containerlab "$@"
          '';
          clab = pkgs.writeShellScriptBin "clab" clabDispatchBody;
          containerlabDispatch = pkgs.writeShellScriptBin "containerlab" clabDispatchBody;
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
              containerlabDispatch  # `containerlab` name, setuid-dispatching (picked up by the VS Code extension)
              clabBin               # flake-pinned containerlab v0.83.0 (nixpkgs 25.05 has 0.67.0, too old for the extension); dispatcher fallback
              clab                  # ... as `clab`, setuid-dispatching (see above)
            ];
            shellHook = ''
              echo "ot-anom dev shell: python312 (+pandas/sklearn/pymodbus), just, tshark, clab"
              echo "lab: cd lab && just --list   (containerlab + docker; container names clab-ot-anom-*)"
            '';
          };
        });
    };
}

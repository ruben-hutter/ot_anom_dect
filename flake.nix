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
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: builtins.listToAttrs
        (map (s: { name = s; value = f s; }) systems);
    in
    {
      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          # containerlab's deploy/destroy need root or a setuid-root binary
          # (deploying as a plain docker-group user is rejected: "This
          # containerlab command requires root privileges or root via SUID").
          # The nix store is read-only, so it cannot carry the setuid bit and
          # the flake cannot ship a usable containerlab — the host provides a
          # setuid-root binary instead (here: /usr/bin/containerlab, 4755).
          # Both command names below are shims that exec the first setuid-root
          # `containerlab` on PATH: `clab` because lab/justfile invokes it,
          # `containerlab` so the long name works in the dev shell too.
          clabDispatchBody = ''
            while IFS= read -r b; do
              [ -u "$b" ] && exec "$b" "$@"
            done < <(type -aP containerlab)
            msg="no setuid-root containerlab on PATH — install containerlab on the host (https://containerlab.dev/install/); the Nix store cannot carry the setuid bit"
            echo "''${0##*/}: $msg" >&2
            exit 1
          '';
          clab = pkgs.writeShellScriptBin "clab" clabDispatchBody;
          containerlab = pkgs.writeShellScriptBin "containerlab" clabDispatchBody;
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
              clab                  # shim -> the host's setuid-root containerlab (see above)
              containerlab          # ... same shim under the long name
            ];
            shellHook = ''
              echo "ot-anom dev shell: python312 (+pandas/sklearn/pymodbus), just, tshark, clab"
              echo "lab: cd lab && just --list   (containerlab + docker; container names clab-ot-anom-*)"
            '';
          };
        });
    };
}

# VM test: the NixOS module installs ClamUI, polkit maps the policy to the
# helper in the same store path, and the helper keeps its protocol and
# PKEXEC_UID checks and refuses to write NixOS-managed ClamAV files. A small
# probe built from the same derivation reads a protected file the way the GUI
# does: trust check of the store helper, pkexec wrapper and polkit.
{ self }:
{ lib, ... }:
{
  name = "clamui";

  nodes.machine =
    { pkgs, ... }:
    {
      imports = [ self.nixosModules.clamui ];
      programs.clamui.enable = true;
      programs.clamui.package =
        self.packages.${pkgs.stdenv.hostPlatform.system}.clamui.overrideAttrs
          (old: {
            cargoBuildFlags = old.cargoBuildFlags ++ [
              "--example"
              "helper_read_probe"
            ];
            postInstall = old.postInstall + ''
              probe=$(find target -type f -path '*/release/examples/helper_read_probe' | head -n1)
              install -Dm755 "$probe" $out/libexec/clamui/helper_read_probe
            '';
          });
      security.polkit.enablePkexecWrapper = true;

      services.clamav.daemon.enable = true;
      services.clamav.updater.enable = true;
      # No network in the test VM: keep the ClamAV services from starting.
      systemd.services.clamav-daemon.wantedBy = lib.mkForce [ ];
      systemd.services.clamav-freshclam.wantedBy = lib.mkForce [ ];
      systemd.timers.clamav-freshclam.wantedBy = lib.mkForce [ ];

      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
      };

      # Lets the test user pass the admin check without an agent, so the
      # test reaches the helper through pkexec and the shipped policy.
      security.polkit.extraConfig = ''
        polkit.addRule(function(action, subject) {
          if (action.id == "io.github.linx_systems.clamui.apply-preferences" && subject.user == "alice") {
            return polkit.Result.YES;
          }
        });
      '';
    };

  testScript =
    { nodes, ... }:
    let
      package = nodes.machine.programs.clamui.package;
      helper = "${package}/bin/clamui-apply-preferences";
      probe = "${package}/libexec/clamui/helper_read_probe";
    in
    ''
      machine.wait_for_unit("multi-user.target")

      with subtest("package and policy are installed"):
          machine.succeed("test -x /run/current-system/sw/bin/clamui")
          machine.succeed("test -f /run/current-system/sw/share/applications/io.github.linx_systems.ClamUI.desktop")
          policy = machine.succeed("cat /run/current-system/sw/share/polkit-1/actions/io.github.linx_systems.ClamUI.policy")
          assert "${helper}" in policy, "policy does not name the store helper"
          assert "/usr/bin/clamui-apply-preferences" not in policy

      with subtest("helper is a root-owned, read-only ELF binary"):
          machine.succeed("test \"$(stat -c %u:%a ${helper})\" = 0:555")
          machine.succeed("head -c4 ${helper} | grep -q ELF")

      with subtest("helper keeps its PKEXEC_UID and protocol checks"):
          status = machine.execute("${helper} --protocol=4 --read-config /etc/clamav/clamd.conf")[0]
          assert status == 3, f"expected exit 3 without PKEXEC_UID, got {status}"
          status = machine.execute("PKEXEC_UID=1000 ${helper} --protocol=3 --read-config /etc/clamav/clamd.conf")[0]
          assert status == 4, f"expected exit 4 for a foreign protocol, got {status}"

      with subtest("pkexec runs the store helper, which refuses NixOS-managed writes"):
          machine.succeed("install -d -o alice /tmp/stage && echo 'LogVerbose yes' > /tmp/stage/clamd.conf && chown alice /tmp/stage/clamd.conf")
          status, output = machine.execute(
              "su - alice -c '/run/wrappers/bin/pkexec ${helper} --protocol=4 /tmp/stage/clamd.conf /etc/clamav/clamd.conf' 2>&1"
          )
          assert "NixOS manages the ClamAV configuration" in output, output
          assert status == 1, f"expected exit 1, got {status}: {output}"
          machine.fail("grep -q '^LogVerbose yes' /etc/clamav/clamd.conf")

      with subtest("ClamUI trusts the store helper and reads through pkexec"):
          machine.succeed("install -m 0600 -o root -g root /dev/null /etc/clamav/clamui-probe.conf")
          machine.succeed("echo 'LogTime yes' > /etc/clamav/clamui-probe.conf")
          machine.fail("su - alice -c 'cat /etc/clamav/clamui-probe.conf'")
          output = machine.succeed("su - alice -c '${probe} /etc/clamav/clamui-probe.conf'")
          assert "LogTime yes" in output, output
          # Information only: the module's own files are links into the store.
          status, output = machine.execute("su - alice -c '${probe} /etc/clamav/clamd.conf' 2>&1")
          print(f"probe on /etc/clamav/clamd.conf: exit {status}: {output[:200]}")

      with subtest("the CLI installer refuses on NixOS"):
          status, output = machine.execute("clamui install-privileged-helper 2>&1")
          assert status != 0, output
          assert "programs.clamui.enable" in output, output
    '';
}

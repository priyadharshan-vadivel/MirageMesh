# Mirage Mesh lab (T14): two Ubuntu 24.04 VMs on a NEW dedicated host-only network.
#   mirage-wazuh  192.168.60.10  Wazuh server (profile "manager" by default)
#   mirage-decoy  192.168.60.11  decoy host (Cowrie, decoy account, fake admin, honeytoken, Wazuh agent)
# Run from a WINDOWS checkout (C:\lab\mirage-mesh), never from a \\wsl$ path. See docs/lab_setup.md.
# Nothing here touches other VMs or host-only networks; VM names are fixed below.

# ---- pins and tunables (single place) ----
WAZUH_VERSION   = ENV.fetch("MM_WAZUH_VERSION", "4.14.11")   # ONE pinned release; packages are <ver>-1
COWRIE_TAG      = "v3.1.11"
BOX             = "bento/ubuntu-24.04"
BOX_VERSION     = "202510.26.0"                               # virtualbox amd64 is NOT this version's default arch
SUBNET          = ENV.fetch("MM_SUBNET", "192.168.60")        # must not be 192.168.10.x
WAZUH_IP        = "#{SUBNET}.10"
DECOY_IP        = "#{SUBNET}.11"
PROFILE         = ENV.fetch("MM_WAZUH_PROFILE", "manager")    # "manager" (all experiments) | "full" (demo only)
LAB_PUBKEY      = ENV.fetch("MM_LAB_PUBKEY", "C:/lab/keys/lab_admin.pub")  # public key of the benign admin user

abort("MM_WAZUH_PROFILE must be 'manager' or 'full'") unless %w[manager full].include?(PROFILE)
abort("MM_SUBNET must not be 192.168.10 (existing adapter)") if SUBNET == "192.168.10"
WAZUH_RAM  = PROFILE == "full" ? 8192 : Integer(ENV.fetch("MM_WAZUH_RAM", "2048"))  # manager: Wazuh doc minimum, see lab_setup.md
WAZUH_CPUS = PROFILE == "full" ? 4 : 2

REPO_UPLOADS = [
  ["src", "src"], ["deploy", "deploy"], ["config", "config"],
  ["pyproject.toml", "pyproject.toml"], ["README.md", "README.md"],
].freeze

def upload(vm, extra = [])
  vm.provision "shell", name: "mkdir-upload", privileged: false, inline: "rm -rf /tmp/mirage-upload && mkdir -p /tmp/mirage-upload"
  (REPO_UPLOADS + extra).each do |src, dst|
    vm.provision "file", source: src, destination: "/tmp/mirage-upload/#{dst}"
  end
end

Vagrant.configure("2") do |config|
  config.vm.box = BOX
  config.vm.box_version = BOX_VERSION
  config.vm.box_architecture = "amd64"
  config.vm.box_check_update = false
  config.vm.boot_timeout = 600                                  # VirtualBox on a WSL2 hypervisor boots slowly
  config.vm.synced_folder ".", "/vagrant", disabled: true     # file provisioner only
  config.ssh.insert_key = true

  config.vm.define "mirage-wazuh", primary: true do |w|
    w.vm.hostname = "mirage-wazuh"
    w.vm.network "private_network", ip: WAZUH_IP
    w.vm.provider "virtualbox" do |vb|
      vb.name = "mirage-wazuh"
      vb.cpus = WAZUH_CPUS
      vb.memory = WAZUH_RAM
      vb.gui = false
    end
    upload(w.vm)
    w.vm.provision "shell", name: "wazuh", path: "deploy/lab/provision-wazuh.sh",
                   env: { "WAZUH_VERSION" => WAZUH_VERSION, "PROFILE" => PROFILE, "DECOY_IP" => DECOY_IP }
  end

  config.vm.define "mirage-decoy" do |d|
    unless File.exist?(LAB_PUBKEY) || (ARGV & %w[destroy halt status snapshot ssh-config]).any?
      abort("Lab public key not found: #{LAB_PUBKEY}\nCreate it first (docs/lab_setup.md step 3) or set MM_LAB_PUBKEY.")
    end
    d.vm.hostname = "decoyhost"
    d.vm.network "private_network", ip: DECOY_IP
    d.vm.provider "virtualbox" do |vb|
      vb.name = "mirage-decoy"
      vb.cpus = 2
      vb.memory = 2048
      vb.gui = false
    end
    upload(d.vm, [[LAB_PUBKEY, "lab_admin.pub"]])
    d.vm.provision "shell", name: "decoy", path: "deploy/lab/provision-decoy.sh",
                   env: { "WAZUH_VERSION" => WAZUH_VERSION, "COWRIE_TAG" => COWRIE_TAG,
                          "DECOY_IP" => DECOY_IP, "WAZUH_IP" => WAZUH_IP }
    # Run on demand AFTER verification and a snapshot: vagrant provision mirage-decoy --provision-with harden
    d.vm.provision "shell", name: "harden", run: "never", path: "deploy/lab/harden-decoy.sh",
                   env: { "DECOY_IP" => DECOY_IP }
  end
end

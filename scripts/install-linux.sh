#!/bin/bash
# Установка xFloat agent на Linux (Ubuntu / Pop!_OS — deb, Fedora — rpm).
#   ./install-linux.sh xfloat-agent_0.1.0-1_arm64.deb
# Ставит пакет, включает pcscd, заводит systemd user unit демона.
set -euo pipefail

PKG="${1:-}"
if [ -z "$PKG" ] || [ ! -f "$PKG" ]; then
  echo "нужно: $0 путь/к/xfloat-agent.(deb|rpm)"
  exit 2
fi

# Сопутствующее: CCID-драйвер (без него pcscd не видит ридер),
# буфер обмена (Wayland+X11), диалог PIN для браузера.
case "$PKG" in
  *.deb)
    sudo apt-get update -q || true
    sudo apt-get install -y libccid wl-clipboard xclip zenity || true
    sudo apt-get install -y "./$PKG" ;;
  *.rpm)
    sudo dnf install -y ccid wl-clipboard xclip zenity || true
    sudo dnf install -y "$PKG" ;;
  *) echo "не deb и не rpm"; exit 2 ;;
esac

# PC/SC — без него с картой не поговорить.
sudo systemctl enable --now pcscd.socket pcscd 2>/dev/null || sudo systemctl enable --now pcscd.socket

# polkit: доступ к смарт-карте текущему пользователю (иначе pcscd режет).
sudo tee /etc/polkit-1/rules.d/49-xfloat-pcsc.rules >/dev/null <<POLKIT
// xFloat: доступ к PC/SC пользователю $USER
polkit.addRule(function(action, subject) {
  if ((action.id == "org.debian.pcsc-lite.access_pcsc" ||
       action.id == "org.debian.pcsc-lite.access_card") &&
      subject.user == "$USER") { return polkit.Result.YES; }
});
POLKIT
sudo systemctl restart polkit 2>/dev/null || true

# Демон — user unit. Пакет уже привёз его в /usr/lib/systemd/user и
# включил для всех сеансов (--global), поэтому здесь остаётся только
# поднять службу в ТЕКУЩЕМ сеансе: --global действует со следующего
# входа. install-daemon оставлен запасным путём — на случай, когда
# бинарь поставили руками, мимо пакета.
systemctl --user daemon-reload 2>/dev/null || true
if systemctl --user start secrets-yubikey.service 2>/dev/null; then
  echo "демон поднят (юнит из пакета)"
else
  xfloat-agent install-daemon
fi

echo
echo "Готово. В профиль оболочки:"
echo "  export SSH_AUTH_SOCK=\"\${XDG_DATA_HOME:-\$HOME/.local/share}/secrets-yubikey/ssh-agent.sock\""
echo "Дальше: воткнуть ключ → xfloat-agent probe"

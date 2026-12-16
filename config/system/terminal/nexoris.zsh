# /usr/share/nexoris/zsh/nexoris.zsh — NEXORIS terminal environment.
# Lightweight alternative to Oh My Zsh: only Debian-packaged plugins, no network at startup.

# ---- history ---------------------------------------------------------------
HISTFILE=${HISTFILE:-$HOME/.zsh_history}
HISTSIZE=50000
SAVEHIST=50000
setopt EXTENDED_HISTORY HIST_IGNORE_DUPS HIST_IGNORE_SPACE HIST_REDUCE_BLANKS
setopt INC_APPEND_HISTORY SHARE_HISTORY HIST_VERIFY
# Commands starting with a space are not recorded (useful for secrets on the command line).

# ---- completion & behaviour -------------------------------------------------
autoload -Uz compinit && compinit -d "${XDG_CACHE_HOME:-$HOME/.cache}/zcompdump-$ZSH_VERSION"
zstyle ':completion:*' menu select
zstyle ':completion:*' matcher-list 'm:{a-z}={A-Za-z}'
setopt AUTO_CD INTERACTIVE_COMMENTS NO_BEEP
bindkey -e
bindkey '^[[1;5C' forward-word
bindkey '^[[1;5D' backward-word

# ---- PATH: per-user tool installs (pipx, go, cargo) ---------------------------
typeset -U path
path=("$HOME/.local/bin" "$HOME/go/bin" "$HOME/.cargo/bin" $path)

# ---- prompt -----------------------------------------------------------------
autoload -Uz vcs_info add-zsh-hook
zstyle ':vcs_info:git:*' formats ' %F{141}⎇ %b%f'
_nexoris_precmd() {
  vcs_info
  local vpn=""
  for i in /sys/class/net/wg*(N) /sys/class/net/tun*(N); do
    [[ -e $i ]] && vpn=" %F{46}⛨ vpn%f" && break
  done
  _NX_VPN=$vpn
  _NX_PROJECT=${NEXORIS_PROJECT:+" %F{214}◆ $NEXORIS_PROJECT%f"}
}
add-zsh-hook precmd _nexoris_precmd
setopt PROMPT_SUBST
# user@host in cyan (red when root), path in blue, git branch, VPN and active project markers.
PROMPT=$'%F{238}┌─%f%(!.%F{196}.%F{51})%n@%m%f %F{33}%~%f${vcs_info_msg_0_}${_NX_VPN}${_NX_PROJECT}\n%F{238}└─%f%(?.%F{51}.%F{196})❯%f '
RPROMPT='%(?..%F{196}✗ %?%f)'

# ---- plugins (Debian packages) ---------------------------------------------
[[ -r /usr/share/zsh-autosuggestions/zsh-autosuggestions.zsh ]] && \
  source /usr/share/zsh-autosuggestions/zsh-autosuggestions.zsh
ZSH_AUTOSUGGEST_HIGHLIGHT_STYLE='fg=#4A5668'
[[ -r /usr/share/doc/fzf/examples/key-bindings.zsh ]] && source /usr/share/doc/fzf/examples/key-bindings.zsh

# ---- aliases ----------------------------------------------------------------
alias ls='ls --color=auto' ll='ls -lah' la='ls -A'
alias grep='grep --color=auto' ip='ip -color=auto'
command -v batcat >/dev/null && alias cat='batcat --paging=never --style=plain'
alias ports='ss -tulpn'                      # listening sockets
alias myip='ip -brief address'               # local addresses (no external lookup)
alias fw='sudo nft list table inet nexoris'  # show the NEXORIS firewall table
alias nxcc='nexoris-control-center'
alias nxtools='nexoris-control-center --page tools'
alias sha='sha256sum'

# Scope guard: refuse to run a command against a target outside the active project's scope.
#   nxscope check 10.0.0.5     (uses NEXORIS_PROJECT)
nxscope() { nexoris-scope "$@"; }

# Start a recorded session for an engagement: everything typed and printed goes to evidence.
nxrecord() {
  local dir="${XDG_DATA_HOME:-$HOME/.local/share}/nexoris/recordings"
  mkdir -p -m 700 "$dir"
  local file="$dir/$(date -u +%Y%m%dT%H%M%SZ)-${NEXORIS_PROJECT:-session}.log"
  echo "Recording to $file (exit to stop)"
  script -q -f --log-io "$file"
  sha256sum "$file" > "$file.sha256"
}

# ---- syntax highlighting must be sourced last --------------------------------
[[ -r /usr/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh ]] && \
  source /usr/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh

# ---- banner on interactive login shells only -----------------------------------
if [[ -o login && -o interactive && -z $NEXORIS_NO_BANNER && -x /usr/bin/nexoris-banner ]]; then
  /usr/bin/nexoris-banner
fi

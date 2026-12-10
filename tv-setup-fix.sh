#!/data/data/com.termux/files/usr/bin/bash
export HOME=/data/data/com.termux/files/home
export PREFIX=/data/data/com.termux/files/usr
export TMPDIR=/data/data/com.termux/files/usr/tmp
export PATH=$PREFIX/bin:$PATH
export LANG=en_US.UTF-8
exec > "$HOME/tv-setup.log" 2>&1
echo "deb https://packages.termux.dev/apt/termux-main stable main" > $PREFIX/etc/apt/sources.list
echo "=== SETUP DIMULAI $(date) ==="
echo "=== [0/6] hosts fix crates.io ==="
touch $PREFIX/etc/hosts
sed -i '/index\.crates\.io/d; /static\.crates\.io/d' $PREFIX/etc/hosts
echo "198.18.194.230 index.crates.io" >> $PREFIX/etc/hosts
echo "198.18.194.231 static.crates.io" >> $PREFIX/etc/hosts
cat $PREFIX/etc/hosts
cd $HOME
echo "=== [1/6] pkg update ==="
pkg update -y
echo "=== [2/6] pkg install ==="
pkg install -y python git python-cryptography python-pillow rust clang cloudflared
echo "=== [3/6] clone muse-pc-agent ==="
if [ ! -d muse-pc-agent ]; then
  git clone https://github.com/argajienbi/muse-pc-agent.git
else
  echo "repo sudah ada"
fi
cd muse-pc-agent
chmod +x setup.sh start.sh new-token.sh
echo "=== [4/6] venv + PyJWT ==="
sed -i '/^cryptography==/d' requirements.txt
rm -rf .venv
python -m venv --system-site-packages .venv
.venv/bin/pip install --no-deps "PyJWT==2.15.1"
echo "=== [5/6] setup.sh ==="
bash ./setup.sh < /dev/null
echo "=== [6/6] SELESAI ==="
echo "TV_SETUP_DONE"

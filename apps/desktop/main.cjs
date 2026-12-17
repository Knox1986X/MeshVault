// VaultX desktop shell — local Electron window around the built web UI.
// All vault data stays in the app's IndexedDB; no external requests are needed.
'use strict';
const { app, BrowserWindow, session } = require('electron');
const path = require('node:path');

// single instance — a second launch focuses the first
if (!app.requestSingleInstanceLock()) {
  app.quit();
}

function createWindow() {
  const win = new BrowserWindow({
    width: 1280,
    height: 840,
    minWidth: 760,
    minHeight: 520,
    title: 'VaultX',
    backgroundColor: '#0e1116',
    autoHideMenuBar: true,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });

  // Deny every permission request (notifications, media, geolocation…) — the app needs none.
  session.defaultSession.setPermissionRequestHandler((wc, permission, cb) => cb(false));

  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
}

app.whenReady().then(() => {
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('second-instance', () => {
  const win = BrowserWindow.getAllWindows()[0];
  if (win) {
    if (win.isMinimized()) win.restore();
    win.focus();
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

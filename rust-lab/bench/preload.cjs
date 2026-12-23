const { contextBridge, ipcRenderer } = require('electron')

contextBridge.exposeInMainWorld('__TAURI__', {
  core: {
    invoke(command) {
      if (command === 'lab_snapshot' || command === 'lab_visible') return ipcRenderer.invoke(command)
      throw new Error('Unsupported benchmark command')
    }
  }
})

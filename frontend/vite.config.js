import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  // Dùng chung file .env ở thư mục gốc với backend.
  envDir: '../',
})

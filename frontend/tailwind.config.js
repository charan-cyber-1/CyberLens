/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        neo: {
          black: '#111111',
          dark: '#1c1c1c',
          gray: '#777777',
          lightgray: '#999999',
          border: '#e5e5e5',
          borderlight: '#f0f0f0',
          bg: '#ffffff',
          card: '#ffffff',
          mint: '#a7f3d0',
          peach: '#fed7aa',
          coral: '#fecdd3',
        }
      },
      fontFamily: {
        sans: ['"Plus Jakarta Sans"', 'Inter', '-apple-system', 'BlinkMacSystemFont', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'monospace'],
      },
      borderWidth: {
        '1.5': '1.5px',
      }
    },
  },
  plugins: [],
}

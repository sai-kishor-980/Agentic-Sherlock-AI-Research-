/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ['class'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        obsidian: '#0B0B10',
        surface: '#12121B',
        elevated: '#191925',
        hairline: '#292936',
        violetGlow: '#8B5CF6',
        violetBright: '#A78BFA',
        mutedCopy: '#A1A1AA',
        dimTitle: '#6B6B7B',
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        display: ['"Space Grotesk"', 'Inter', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'monospace'],
      },
    },
  },
  plugins: [],
}


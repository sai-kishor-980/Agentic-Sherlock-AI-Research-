/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvasLight: '#F8FAFC',
        surfaceLight: '#FFFFFF',
        obsidian: '#08080F',
        surfaceDark: '#10101B',
        elevatedDark: '#171726',
        hairlineDark: '#29293D',
        electricBlue: '#2563EB',
        violetGlow: '#7C3AED',
        violetBright: '#A78BFA',
        cyanTrace: '#06B6D4',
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


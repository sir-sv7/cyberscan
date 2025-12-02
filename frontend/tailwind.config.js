/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        'hacker-black': '#0a0a0a',
        'hacker-green': '#00ff41',
        'hacker-dark-green': '#008F11',
        'hacker-gray': '#1a1a1a',
      },
      fontFamily: {
        mono: ['"Fira Code"', 'monospace'],
      }
    },
  },
  plugins: [],
}

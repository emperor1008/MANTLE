/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    './pages/**/*.{js,ts,jsx,tsx}',
    './components/**/*.{js,ts,jsx,tsx}',
    './lib/**/*.{js,ts,jsx,tsx}',
  ],
  theme: {
    extend: {
      colors: {
        charcoal: 'hsl(var(--background))',
        obsidian: 'hsl(var(--hero-bg))',
        'emerald-brand': 'hsl(var(--primary))',
        'charcoal-border': 'hsl(var(--border))',
        'charcoal-muted': 'hsl(var(--muted-foreground))',
        'charcoal-surface': 'hsl(var(--secondary))',
        'nav-button': 'hsl(var(--nav-button))',
        ivory: '#F4F2E9',
        softgreen: '#EAF0E8',
        evergreen: '#123C2F',
        forest: '#0D2B23',
        jade: '#258461',
        mint: '#B8E3C6',
        surface: '#FFFEFA',
        ink: '#20352C',
        muted: '#75847B',
        border: '#DFE6DC',
        success: '#23865C',
        warning: '#D69C42',
        danger: '#D66B55',
      },
      fontFamily: {
        display: ['Sora', '"Plus Jakarta Sans"', 'system-ui', '-apple-system', 'sans-serif'],
        sans: ['Sora', 'Inter', '"Plus Jakarta Sans"', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['"JetBrains Mono"', '"Cascadia Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      boxShadow: {
        emerald: '0 10px 28px -10px rgba(18, 60, 47, 0.14), 0 2px 8px -2px rgba(13, 43, 35, 0.06)',
        'emerald-lg': '0 18px 40px -14px rgba(13, 43, 35, 0.22), 0 6px 14px -4px rgba(37, 132, 97, 0.10)',
        mantle: '4px 4px 0px #0D2B23',
        'mantle-jade': '4px 4px 0px #258461',
        'mantle-mint': '4px 4px 0px #B8E3C6',
      },
    },
  },
  plugins: [],
};

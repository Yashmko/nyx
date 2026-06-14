/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        bg: '#0a0a0f',
        surface: '#111118',
        border: '#1e1e2e',
        accent: '#7c3aed',
        warning: '#f59e0b',
        danger: '#ef4444',
        text: '#e2e8f0',
        muted: '#64748b',
      },
      fontFamily: {
        heading: ['SingleGhost', 'Cinzel', 'serif'],
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'monospace'],
      },
      borderRadius: {
        card: '12px',
      },
      keyframes: {
        slideInRight: {
          '0%': { transform: 'translateX(24px)', opacity: '0' },
          '100%': { transform: 'translateX(0)', opacity: '1' },
        },
        bob: {
          '0%, 100%': { transform: 'translateY(0)' },
          '50%': { transform: 'translateY(-4px)' },
        },
        pulseOnce: {
          '0%': { transform: 'scale(1)', opacity: '1' },
          '50%': { transform: 'scale(1.04)', opacity: '0.85' },
          '100%': { transform: 'scale(1)', opacity: '1' },
        },
        catBounce: {
          '0%': { transform: 'scale(1)' },
          '50%': { transform: 'scale(1.2)' },
          '100%': { transform: 'scale(1)' },
        },
      },
      animation: {
        'slide-in-right': 'slideInRight 200ms ease',
        bob: 'bob 2s ease-in-out infinite',
        'pulse-once': 'pulseOnce 300ms ease',
        'cat-bounce': 'catBounce 300ms ease',
      },
    },
  },
  plugins: [],
};

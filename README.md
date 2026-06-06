# Cryptography Explorer - ECDSA & Ed25519 Interactive Tutorial

An interactive web-based tutorial to help learners understand ECDSA (Elliptic Curve Digital Signature Algorithm) and Ed25519 key generation.

## 🌐 Live Demo

This GitHub page can be hosted directly on GitHub Pages. Simply enable GitHub Pages in your repository settings.

## 📚 What You'll Learn

This interactive tutorial covers:

- **ECDSA** (Elliptic Curve Digital Signature Algorithm) - Used in Bitcoin, Ethereum, and TLS
- **Ed25519** - A modern alternative used in SSH, Signal Protocol, and many cryptocurrencies

## ✨ Features

### Step-by-Step Visual Examples
- See how private and public keys are derived for each algorithm
- Interactive elliptic curve visualizations
- Animated scalar multiplication demonstrations

### Rich Interactive Visuals
- Visual representation of coordinate points on the curve
- Step-by-step animation of point addition and scalar multiplication
- Real-time key generation demonstrations

### Performance Comparison
- Benchmark comparisons between ECDSA and Ed25519
- Signature size comparisons
- Detailed feature comparison table

## 🚀 Getting Started

### Option 1: GitHub Pages (Recommended)

1. Push this repository to GitHub
2. Go to Settings → Pages
3. Select the main branch as source
4. Your site will be available at `https://yourusername.github.io/repo-name/`

### Option 2: Local Development

Simply open `index.html` in a modern web browser. No build process required!

```bash
# Using Python's built-in server
python -m http.server 8000

# Or using Node.js
npx serve .
```

Then visit `http://localhost:8000`

## 📁 Project Structure

```
cryptography-explorer/
├── index.html          # Main HTML file with all content
├── css/
│   └── style.css       # Styling and animations
├── js/
│   └── main.js         # Interactive logic and visualizations
├── assets/             # Additional assets (if needed)
└── README.md           # This file
```

## 🎯 Learning Path

1. **Introduction** - Overview of elliptic curve cryptography
2. **ECDSA Tutorial** - Step-by-step key generation with visualization
3. **Ed25519 Tutorial** - Modern approach to digital signatures
4. **Comparison** - Performance benchmarks and feature comparison

## 🔧 Technologies Used

- Pure HTML5, CSS3, and JavaScript (ES6+)
- Canvas API for visualizations
- Web Crypto API for cryptographic operations
- No external dependencies required

## ⚠️ Disclaimer

This tutorial uses simplified curves and implementations for educational purposes only. **Never use these implementations in production systems.** Always use well-audited cryptographic libraries such as:

- [libsodium](https://libsodium.org/)
- [OpenSSL](https://www.openssl.org/)
- [Bouncy Castle](https://www.bouncycastle.org/)
- Platform-specific crypto APIs

## 📝 License

This project is open source and available for educational purposes.

## 🤝 Contributing

Contributions are welcome! Feel free to submit issues or pull requests to improve the tutorial.
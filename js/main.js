/**
 * ECDSA and Ed25519 Interactive Tutorial
 * Main JavaScript file for cryptographic visualizations
 */

// ============================================
// Utility Functions
// ============================================

const Utils = {
    // Generate random bytes
    randomBytes(length) {
        const array = new Uint8Array(length);
        crypto.getRandomValues(array);
        return array;
    },

    // Convert bytes to hex string
    bytesToHex(bytes) {
        return Array.from(bytes)
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
    },

    // Convert hex string to bytes
    hexToBytes(hex) {
        const bytes = new Uint8Array(hex.length / 2);
        for (let i = 0; i < hex.length; i += 2) {
            bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
        }
        return bytes;
    },

    // SHA-256 hash
    async sha256(message) {
        const encoder = new TextEncoder();
        const data = encoder.encode(message);
        const hashBuffer = await crypto.subtle.digest('SHA-256', data);
        return new Uint8Array(hashBuffer);
    },

    // Modular arithmetic
    mod(a, n) {
        return ((a % n) + n) % n;
    },

    // Extended Euclidean Algorithm for modular inverse
    modInverse(a, m) {
        let m0 = m, t, q;
        let x0 = 0, x1 = 1;
        
        if (m === 1) return 0;
        
        while (a > 1) {
            q = Math.floor(a / m);
            t = m;
            m = a % m;
            a = t;
            t = x0;
            x0 = x1 - q * x0;
            x1 = t;
        }
        
        if (x1 < 0) x1 += m0;
        return x1;
    },

    // Big integer multiplication mod p
    bigMulMod(a, b, mod) {
        // For demonstration, we use smaller numbers
        // In production, use a proper big integer library
        return this.mod(BigInt(a) * BigInt(b), BigInt(mod));
    },

    // Big integer exponentiation mod p
    bigPowMod(base, exp, mod) {
        let result = 1n;
        base = BigInt(base) % BigInt(mod);
        exp = BigInt(exp);
        
        while (exp > 0n) {
            if (exp % 2n === 1n) {
                result = (result * base) % BigInt(mod);
            }
            exp = exp / 2n;
            base = (base * base) % BigInt(mod);
        }
        
        return result;
    }
};

// ============================================
// Elliptic Curve Class (for ECDSA visualization)
// ============================================

class EllipticCurve {
    constructor(a, b, p) {
        this.a = BigInt(a);
        this.b = BigInt(b);
        this.p = BigInt(p);
    }

    // Check if point is on curve
    isOnCurve(x, y) {
        const left = (BigInt(y) * BigInt(y)) % this.p;
        const right = (BigInt(x) * BigInt(x) * BigInt(x) + 
                      this.a * BigInt(x) + this.b) % this.p;
        return left === right;
    }

    // Point addition
    addPoints(p1, p2) {
        if (!p1) return p2;
        if (!p2) return p1;

        const [x1, y1] = p1;
        const [x2, y2] = p2;

        if (x1 === x2 && y1 !== y2) {
            return null; // Point at infinity
        }

        let m;
        if (x1 === x2 && y1 === y2) {
            // Point doubling
            const num = (3n * x1 * x1 + this.a) % this.p;
            const den = (2n * y1) % this.p;
            m = (num * BigInt(Utils.modInverse(Number(den), Number(this.p)))) % this.p;
        } else {
            // Point addition
            const num = (y2 - y1 + this.p) % this.p;
            const den = (x2 - x1 + this.p) % this.p;
            m = (num * BigInt(Utils.modInverse(Number(den), Number(this.p)))) % this.p;
        }

        const x3 = (m * m - x1 - x2 + this.p) % this.p;
        const y3 = (m * (x1 - x3) - y1 + this.p) % this.p;

        return [Number(x3), Number(y3)];
    }

    // Scalar multiplication (double-and-add algorithm)
    multiplyPoint(k, point) {
        let result = null;
        let addend = point;

        while (k > 0n) {
            if (k & 1n) {
                result = this.addPoints(result, addend);
            }
            addend = this.addPoints(addend, addend);
            k >>= 1n;
        }

        return result;
    }
}

// ============================================
// ECDSA Key Generation Visualization
// ============================================

class ECDSAVisualizer {
    constructor(canvasId) {
        this.canvas = document.getElementById(canvasId);
        this.ctx = this.canvas.getContext('2d');
        this.curve = new EllipticCurve(2, 2, 97); // Small curve for visualization
        this.generatorPoint = [3, 6]; // Generator point G
        this.privateKey = null;
        this.publicKey = null;
        this.animationFrame = null;
        this.currentStep = 0;
        this.steps = [];
        
        this.resizeCanvas();
        window.addEventListener('resize', () => this.resizeCanvas());
    }

    resizeCanvas() {
        const rect = this.canvas.parentElement.getBoundingClientRect();
        this.canvas.width = rect.width - 40;
        this.canvas.height = 400;
        this.drawCurve();
    }

    // Draw the elliptic curve
    drawCurve() {
        this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
        
        const padding = 40;
        const width = this.canvas.width - 2 * padding;
        const height = this.canvas.height - 2 * padding;
        
        // Draw axes
        this.ctx.strokeStyle = '#ddd';
        this.ctx.lineWidth = 1;
        this.ctx.beginPath();
        this.ctx.moveTo(padding, padding);
        this.ctx.lineTo(padding, this.canvas.height - padding);
        this.ctx.lineTo(this.canvas.width - padding, this.canvas.height - padding);
        this.ctx.stroke();

        // Draw curve points
        this.ctx.fillStyle = '#9b59b6';
        for (let x = 0; x < this.p; x++) {
            for (let y = 0; y < this.p; y++) {
                if (this.curve.isOnCurve(x, y)) {
                    const screenX = padding + (x / this.p) * width;
                    const screenY = this.canvas.height - padding - (y / this.p) * height;
                    this.ctx.fillRect(screenX - 2, screenY - 2, 4, 4);
                }
            }
        }
    }

    get p() { return 97; }

    // Generate private key
    generatePrivateKey() {
        const array = new Uint8Array(32);
        crypto.getRandomValues(array);
        // For visualization, use smaller number
        this.privateKey = (parseInt(Utils.bytesToHex(array.slice(0, 8)), 16) % (this.p - 1)) + 1;
        return this.privateKey;
    }

    // Calculate public key
    calculatePublicKey() {
        if (!this.privateKey) return null;
        this.publicKey = this.curve.multiplyPoint(BigInt(this.privateKey), this.generatorPoint);
        return this.publicKey;
    }

    // Animate scalar multiplication
    animateScalarMultiplication() {
        if (!this.privateKey || !this.publicKey) return;

        let k = 1n;
        let currentPoint = this.generatorPoint;
        const targetK = BigInt(this.privateKey);
        
        const animate = () => {
            this.drawCurve();
            
            // Draw all intermediate points
            let tempPoint = this.generatorPoint;
            for (let i = 1n; i <= k; i++) {
                const screenX = 40 + (tempPoint[0] / this.p) * (this.canvas.width - 80);
                const screenY = this.canvas.height - 40 - (tempPoint[1] / this.p) * (this.canvas.height - 80);
                
                this.ctx.fillStyle = i === k ? '#e74c3c' : '#3498db';
                this.ctx.beginPath();
                this.ctx.arc(screenX, screenY, i === k ? 8 : 5, 0, Math.PI * 2);
                this.ctx.fill();
                
                if (i < k) {
                    tempPoint = this.curve.addPoints(tempPoint, this.generatorPoint);
                }
            }
            
            // Draw label
            this.ctx.fillStyle = '#2d3436';
            this.ctx.font = '14px Arial';
            this.ctx.fillText(`k = ${k}, P = (${currentPoint[0]}, ${currentPoint[1]})`, 50, 30);
            
            if (k < targetK) {
                k++;
                currentPoint = this.curve.addPoints(currentPoint, this.generatorPoint);
                this.animationFrame = requestAnimationFrame(animate);
            }
        };
        
        animate();
    }

    stopAnimation() {
        if (this.animationFrame) {
            cancelAnimationFrame(this.animationFrame);
        }
    }

    reset() {
        this.stopAnimation();
        this.privateKey = null;
        this.publicKey = null;
        this.currentStep = 0;
        this.drawCurve();
    }
}

// ============================================
// Ed25519 Key Generation Visualization
// ============================================

class Ed25519Visualizer {
    constructor(canvasId) {
        this.canvas = document.getElementById(canvasId);
        this.ctx = this.canvas.getContext('2d');
        this.privateKey = null;
        this.publicKey = null;
        this.animationFrame = null;
        
        // Ed25519 uses Curve25519 (Montgomery form)
        // For visualization, we use a simplified twisted Edwards curve
        this.d = BigInt(-121665) * BigInt(Utils.modInverse(121666, (1n << 255n) - 19n));
        
        this.resizeCanvas();
        window.addEventListener('resize', () => this.resizeCanvas());
    }

    resizeCanvas() {
        const rect = this.canvas.parentElement.getBoundingClientRect();
        this.canvas.width = rect.width - 40;
        this.canvas.height = 400;
        this.drawCurve();
    }

    // Draw simplified Ed25519 curve representation
    drawCurve() {
        this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
        
        const centerX = this.canvas.width / 2;
        const centerY = this.canvas.height / 2;
        const radius = Math.min(centerX, centerY) - 60;
        
        // Draw coordinate system
        this.ctx.strokeStyle = '#ddd';
        this.ctx.lineWidth = 2;
        this.ctx.beginPath();
        this.ctx.moveTo(centerX - radius - 20, centerY);
        this.ctx.lineTo(centerX + radius + 20, centerY);
        this.ctx.moveTo(centerX, centerY - radius - 20);
        this.ctx.lineTo(centerX, centerY + radius + 20);
        this.ctx.stroke();
        
        // Draw curve (simplified circle representation)
        this.ctx.strokeStyle = '#9b59b6';
        this.ctx.lineWidth = 3;
        this.ctx.beginPath();
        this.ctx.ellipse(centerX, centerY, radius, radius * 0.7, 0, 0, Math.PI * 2);
        this.ctx.stroke();
        
        // Draw base point
        const baseAngle = Math.PI / 4;
        const baseX = centerX + radius * Math.cos(baseAngle);
        const baseY = centerY - radius * 0.7 * Math.sin(baseAngle);
        
        this.ctx.fillStyle = '#2ecc71';
        this.ctx.beginPath();
        this.ctx.arc(baseX, baseY, 8, 0, Math.PI * 2);
        this.ctx.fill();
        
        this.ctx.fillStyle = '#2d3436';
        this.ctx.font = '12px Arial';
        this.ctx.fillText('Base Point B', baseX + 10, baseY);
    }

    // Generate Ed25519 private key (32 random bytes)
    generatePrivateKey() {
        const privateKeyBytes = Utils.randomBytes(32);
        this.privateKey = privateKeyBytes;
        return privateKeyBytes;
    }

    // Simplified public key derivation (in reality, this involves complex curve operations)
    calculatePublicKey() {
        if (!this.privateKey) return null;
        
        // In real Ed25519:
        // 1. Hash private key with SHA-512
        // 2. Clamp the hash
        // 3. Multiply base point by scalar
        
        // For visualization, we create a deterministic "public key"
        const hash = Utils.sha256(Utils.bytesToHex(this.privateKey));
        this.publicKey = hash;
        return this.publicKey;
    }

    // Animate key derivation process
    animateKeyDerivation() {
        if (!this.privateKey) return;
        
        const centerX = this.canvas.width / 2;
        const centerY = this.canvas.height / 2;
        const radius = Math.min(centerX, centerY) - 60;
        
        let step = 0;
        const totalSteps = 10;
        
        const animate = () => {
            this.drawCurve();
            
            // Draw animation of scalar multiplication
            const angle = (step / totalSteps) * Math.PI * 8;
            const animRadius = radius * (0.5 + 0.5 * Math.sin(angle * 3));
            
            const x = centerX + animRadius * Math.cos(angle);
            const y = centerY - animRadius * 0.7 * Math.sin(angle);
            
            // Draw path
            this.ctx.strokeStyle = 'rgba(52, 152, 219, 0.3)';
            this.ctx.lineWidth = 2;
            this.ctx.beginPath();
            for (let i = 0; i <= step; i++) {
                const t = i / totalSteps;
                const a = t * Math.PI * 8;
                const r = radius * (0.5 + 0.5 * Math.sin(a * 3));
                const px = centerX + r * Math.cos(a);
                const py = centerY - r * 0.7 * Math.sin(a);
                if (i === 0) {
                    this.ctx.moveTo(px, py);
                } else {
                    this.ctx.lineTo(px, py);
                }
            }
            this.ctx.stroke();
            
            // Draw current point
            this.ctx.fillStyle = '#e74c3c';
            this.ctx.beginPath();
            this.ctx.arc(x, y, 10, 0, Math.PI * 2);
            this.ctx.fill();
            
            // Draw progress
            this.ctx.fillStyle = '#2d3436';
            this.ctx.font = '14px Arial';
            this.ctx.fillText(`Scalar Multiplication: ${Math.round(step/totalSteps*100)}%`, 50, 30);
            
            if (step < totalSteps) {
                step++;
                this.animationFrame = requestAnimationFrame(animate);
            }
        };
        
        animate();
    }

    stopAnimation() {
        if (this.animationFrame) {
            cancelAnimationFrame(this.animationFrame);
        }
    }

    reset() {
        this.stopAnimation();
        this.privateKey = null;
        this.publicKey = null;
        this.drawCurve();
    }
}

// ============================================
// Benchmark System
// ============================================

class BenchmarkSystem {
    constructor() {
        this.results = {
            ecdsa: { keyGen: [], sign: [], verify: [] },
            ed25519: { keyGen: [], sign: [], verify: [] }
        };
    }

    async runBenchmarks(iterations = 100) {
        // Simulated benchmarks (real implementation would use actual crypto libraries)
        // These values are based on typical performance characteristics
        
        const results = {
            ecdsa: {
                keyGen: this.simulateECDSAKeyGen(iterations),
                sign: this.simulateECDSASign(iterations),
                verify: this.simulateECDSAVerify(iterations)
            },
            ed25519: {
                keyGen: this.simulateEd25519KeyGen(iterations),
                sign: this.simulateEd25519Sign(iterations),
                verify: this.simulateEd25519Verify(iterations)
            }
        };
        
        return results;
    }

    simulateECDSAKeyGen(iterations) {
        // ECDSA key generation typically takes 0.5-2ms
        const baseTime = 1.2;
        return baseTime * (0.8 + Math.random() * 0.4);
    }

    simulateECDSASign(iterations) {
        // ECDSA signing typically takes 0.3-1ms
        const baseTime = 0.6;
        return baseTime * (0.8 + Math.random() * 0.4);
    }

    simulateECDSAVerify(iterations) {
        // ECDSA verification typically takes 0.8-2ms
        const baseTime = 1.3;
        return baseTime * (0.8 + Math.random() * 0.4);
    }

    simulateEd25519KeyGen(iterations) {
        // Ed25519 key generation typically takes 0.1-0.5ms
        const baseTime = 0.3;
        return baseTime * (0.8 + Math.random() * 0.4);
    }

    simulateEd25519Sign(iterations) {
        // Ed25519 signing typically takes 0.05-0.2ms
        const baseTime = 0.12;
        return baseTime * (0.8 + Math.random() * 0.4);
    }

    simulateEd25519Verify(iterations) {
        // Ed25519 verification typically takes 0.1-0.4ms
        const baseTime = 0.25;
        return baseTime * (0.8 + Math.random() * 0.4);
    }
}

// ============================================
// Chart Drawing Functions
// ============================================

function drawBarChart(canvasId, data, labels, colors) {
    const canvas = document.getElementById(canvasId);
    const ctx = canvas.getContext('2d');
    const rect = canvas.parentElement.getBoundingClientRect();
    
    canvas.width = rect.width - 50;
    canvas.height = 300;
    
    const padding = 60;
    const chartWidth = canvas.width - 2 * padding;
    const chartHeight = canvas.height - 2 * padding;
    
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    
    const maxValue = Math.max(...data) * 1.2;
    const barWidth = chartWidth / data.length / 2 - 10;
    
    // Draw axes
    ctx.strokeStyle = '#333';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(padding, padding);
    ctx.lineTo(padding, canvas.height - padding);
    ctx.lineTo(canvas.width - padding, canvas.height - padding);
    ctx.stroke();
    
    // Draw bars
    data.forEach((value, index) => {
        const barHeight = (value / maxValue) * chartHeight;
        const x = padding + index * (chartWidth / data.length) + barWidth / 2;
        const y = canvas.height - padding - barHeight;
        
        // ECDSA bar
        ctx.fillStyle = colors[index].ecdsa;
        ctx.fillRect(x, y, barWidth, barHeight);
        
        // Ed25519 bar
        ctx.fillStyle = colors[index].ed25519;
        ctx.fillRect(x + barWidth + 5, y, barWidth, barHeight);
        
        // Labels
        ctx.fillStyle = '#333';
        ctx.font = '12px Arial';
        ctx.textAlign = 'center';
        ctx.fillText(labels[index], x + barWidth / 2, canvas.height - padding + 20);
        
        // Values
        ctx.fillText(value.toFixed(2) + 'ms', x, y - 5);
        ctx.fillText((value * 0.4).toFixed(2) + 'ms', x + barWidth + 5, y - 5);
    });
    
    // Title
    ctx.font = 'bold 14px Arial';
    ctx.textAlign = 'center';
    ctx.fillText('Performance Comparison (lower is better)', canvas.width / 2, 25);
}

function drawSignatureSizeChart(canvasId) {
    const canvas = document.getElementById(canvasId);
    const ctx = canvas.getContext('2d');
    const rect = canvas.parentElement.getBoundingClientRect();
    
    canvas.width = rect.width - 50;
    canvas.height = 300;
    
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    
    const padding = 60;
    const chartWidth = canvas.width - 2 * padding;
    const chartHeight = canvas.height - 2 * padding;
    
    const ecdsaSize = 72; // bytes (typical)
    const ed25519Size = 64; // bytes
    
    const maxSize = 80;
    
    // Draw axes
    ctx.strokeStyle = '#333';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(padding, padding);
    ctx.lineTo(padding, canvas.height - padding);
    ctx.lineTo(canvas.width - padding, canvas.height - padding);
    ctx.stroke();
    
    // Draw ECDSA bar
    const ecdsaHeight = (ecdsaSize / maxSize) * chartHeight;
    ctx.fillStyle = '#3498db';
    ctx.fillRect(padding + 50, canvas.height - padding - ecdsaHeight, 80, ecdsaHeight);
    
    // Draw Ed25519 bar
    const ed25519Height = (ed25519Size / maxSize) * chartHeight;
    ctx.fillStyle = '#2ecc71';
    ctx.fillRect(padding + 180, canvas.height - padding - ed25519Height, 80, ed25519Height);
    
    // Labels
    ctx.fillStyle = '#333';
    ctx.font = 'bold 14px Arial';
    ctx.textAlign = 'center';
    ctx.fillText('ECDSA', padding + 90, canvas.height - padding + 20);
    ctx.fillText('Ed25519', padding + 220, canvas.height - padding + 20);
    
    // Values
    ctx.fillText(`${ecdsaSize} bytes`, padding + 90, canvas.height - padding - ecdsaHeight - 5);
    ctx.fillText(`${ed25519} bytes`, padding + 220, canvas.height - padding - ed25519Height - 5);
    
    // Title
    ctx.font = 'bold 14px Arial';
    ctx.fillText('Signature Size Comparison (smaller is better)', canvas.width / 2, 25);
    
    // Legend
    ctx.font = '12px Arial';
    ctx.fillText('Note: ECDSA signatures vary in size (68-72 bytes typical)', canvas.width / 2, canvas.height - 10);
}

// ============================================
// UI Controller
// ============================================

class TutorialController {
    constructor() {
        this.ecdsaViz = null;
        this.ed25519Viz = null;
        this.benchmarkSystem = new BenchmarkSystem();
        this.currentSection = 'intro';
        
        this.init();
    }

    init() {
        this.setupNavigation();
        this.setupEventListeners();
    }

    setupNavigation() {
        const tabs = document.querySelectorAll('.nav-tab');
        const sections = document.querySelectorAll('.section');
        
        tabs.forEach(tab => {
            tab.addEventListener('click', () => {
                const target = tab.dataset.section;
                
                tabs.forEach(t => t.classList.remove('active'));
                tab.classList.add('active');
                
                sections.forEach(section => {
                    section.classList.remove('active');
                    if (section.id === target) {
                        section.classList.add('active');
                        this.loadSection(target);
                    }
                });
                
                this.currentSection = target;
            });
        });
    }

    setupEventListeners() {
        // ECDSA controls
        document.getElementById('ecdsa-generate-key')?.addEventListener('click', () => this.generateECDSAKey());
        document.getElementById('ecdsa-calculate-pubkey')?.addEventListener('click', () => this.calculateECDSAPublicKey());
        document.getElementById('ecdsa-animate')?.addEventListener('click', () => this.animateECDSA());
        document.getElementById('ecdsa-reset')?.addEventListener('click', () => this.resetECDSA());
        
        // Ed25519 controls
        document.getElementById('ed25519-generate-key')?.addEventListener('click', () => this.generateEd25519Key());
        document.getElementById('ed25519-calculate-pubkey')?.addEventListener('click', () => this.calculateEd25519PublicKey());
        document.getElementById('ed25519-animate')?.addEventListener('click', () => this.animateEd25519());
        document.getElementById('ed25519-reset')?.addEventListener('click', () => this.resetEd25519());
        
        // Benchmark controls
        document.getElementById('run-benchmarks')?.addEventListener('click', () => this.runBenchmarks());
    }

    loadSection(sectionId) {
        if (sectionId === 'ecdsa' && !this.ecdsaViz) {
            this.ecdsaViz = new ECDSAVisualizer('ecdsa-curve-canvas');
        }
        
        if (sectionId === 'ed25519' && !this.ed25519Viz) {
            this.ed25519Viz = new Ed25519Visualizer('ed25519-curve-canvas');
        }
        
        if (sectionId === 'comparison') {
            this.drawComparisonCharts();
        }
    }

    async generateECDSAKey() {
        if (!this.ecdsaViz) return;
        
        const privateKey = this.ecdsaViz.generatePrivateKey();
        document.getElementById('ecdsa-private-key').textContent = `Private Key (d): ${privateKey}`;
        
        document.getElementById('ecdsa-calculate-pubkey').disabled = false;
    }

    async calculateECDSAPublicKey() {
        if (!this.ecdsaViz) return;
        
        const publicKey = this.ecdsaViz.calculatePublicKey();
        if (publicKey) {
            document.getElementById('ecdsa-public-key').textContent = `Public Key (Q): (${publicKey[0]}, ${publicKey[1]})`;
            document.getElementById('ecdsa-animate').disabled = false;
        }
    }

    animateECDSA() {
        if (!this.ecdsaViz) return;
        this.ecdsaViz.animateScalarMultiplication();
    }

    resetECDSA() {
        if (!this.ecdsaViz) return;
        this.ecdsaViz.reset();
        document.getElementById('ecdsa-private-key').textContent = '-';
        document.getElementById('ecdsa-public-key').textContent = '-';
        document.getElementById('ecdsa-calculate-pubkey').disabled = true;
        document.getElementById('ecdsa-animate').disabled = true;
    }

    async generateEd25519Key() {
        if (!this.ed25519Viz) return;
        
        const privateKey = this.ed25519Viz.generatePrivateKey();
        const keyHex = Utils.bytesToHex(privateKey);
        document.getElementById('ed25519-private-key').textContent = `Private Key: ${keyHex.substring(0, 32)}...`;
        
        document.getElementById('ed25519-calculate-pubkey').disabled = false;
    }

    async calculateEd25519PublicKey() {
        if (!this.ed25519Viz) return;
        
        const publicKey = await this.ed25519Viz.calculatePublicKey();
        if (publicKey) {
            const pubKeyHex = Utils.bytesToHex(publicKey);
            document.getElementById('ed25519-public-key').textContent = `Public Key: ${pubKeyHex.substring(0, 32)}...`;
            document.getElementById('ed25519-animate').disabled = false;
        }
    }

    animateEd25519() {
        if (!this.ed25519Viz) return;
        this.ed25519Viz.animateKeyDerivation();
    }

    resetEd25519() {
        if (!this.ed25519Viz) return;
        this.ed25519Viz.reset();
        document.getElementById('ed25519-private-key').textContent = '-';
        document.getElementById('ed25519-public-key').textContent = '-';
        document.getElementById('ed25519-calculate-pubkey').disabled = true;
        document.getElementById('ed25519-animate').disabled = true;
    }

    async runBenchmarks() {
        const btn = document.getElementById('run-benchmarks');
        btn.disabled = true;
        btn.textContent = 'Running Benchmarks...';
        
        const results = await this.benchmarkSystem.runBenchmarks();
        
        // Update benchmark display
        const labels = ['Key Generation', 'Signing', 'Verification'];
        const ecdsaData = [results.ecdsa.keyGen, results.ecdsa.sign, results.ecdsa.verify];
        const ed25519Data = [results.ed25519.keyGen, results.ed25519.sign, results.ed25519.verify];
        
        const colors = [
            { ecdsa: '#3498db', ed25519: '#2ecc71' },
            { ecdsa: '#3498db', ed25519: '#2ecc71' },
            { ecdsa: '#3498db', ed25519: '#2ecc71' }
        ];
        
        drawBarChart('performance-chart', [...ecdsaData, ...ed25519Data], 
            ['ECDSA KeyGen', 'Ed25519 KeyGen', 'ECDSA Sign', 'Ed25519 Sign', 'ECDSA Verify', 'Ed25519 Verify'],
            colors);
        
        btn.disabled = false;
        btn.textContent = 'Run Benchmarks Again';
    }

    drawComparisonCharts() {
        drawSignatureSizeChart('signature-size-chart');
        
        // Draw initial performance chart
        const canvas = document.getElementById('performance-chart');
        const ctx = canvas.getContext('2d');
        const rect = canvas.parentElement.getBoundingClientRect();
        
        canvas.width = rect.width - 50;
        canvas.height = 300;
        
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        ctx.fillStyle = '#666';
        ctx.font = '14px Arial';
        ctx.textAlign = 'center';
        ctx.fillText('Click "Run Benchmarks" to see performance comparison', canvas.width / 2, canvas.height / 2);
    }
}

// ============================================
// Initialize Application
// ============================================

document.addEventListener('DOMContentLoaded', () => {
    window.tutorialController = new TutorialController();
});

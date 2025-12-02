<div align="center">
  <img src="frontend/public/shield.svg" alt="CyberScan Logo" width="120" height="120">
  
  # CyberScan
  
  **Automated Penetration Testing & Reconnaissance Tool**
  
  [![License](https://img.shields.io/badge/license-Educational-blue.svg)](LICENSE)
  [![Python](https://img.shields.io/badge/python-3.8+-green.svg)](https://python.org)
  [![React](https://img.shields.io/badge/react-19.2-blue.svg)](https://reactjs.org)
  
</div>

---

## 🚀 Features

- **DNS Lookup** - Forward and reverse DNS resolution
- **WHOIS Information** - Domain and IP analysis
- **Subdomain Enumeration** - SSL certificate transparency via crt.sh
- **Port Scanning** - Fast scanning of common ports
- **Service Detection** - Identify running services
- **WAF Detection** - Detect web application firewalls
- **Technology Fingerprinting** - Identify CMS, frameworks, and servers

## 🛠️ Tech Stack

**Backend**
- FastAPI - Modern Python web framework
- WebSockets - Real-time communication
- httpx - Async HTTP client

**Frontend**
- React 19 + TypeScript
- Tailwind CSS v4
- Vite - Lightning fast build tool

## ⚡ Quick Start

### Prerequisites
- Python 3.8+
- Node.js 16+

### Installation

**1. Clone the repository**
```bash
git clone https://github.com/sir-sv7/cyberscan.git
cd cyberscan
```

**2. Backend Setup**
```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload
```

**3. Frontend Setup**
```bash
cd frontend
npm install
npm run dev
```

**4. Access the application**
- Frontend: `http://localhost:5173`
- Backend API: `http://localhost:8000`

## 📖 Usage

1. Enter a target (IP address or domain name)
2. Click **START SCAN**
3. View real-time results in the dashboard

## ⚠️ Legal Disclaimer

**For Educational Purposes Only**

This tool is designed for authorized security testing and educational purposes. Only scan targets you have explicit permission to test. Unauthorized scanning may be illegal in your jurisdiction.

## 👨‍💻 Developer

Created by **[@sir-sv7](https://github.com/sir-sv7)**

## 📄 License

This project is for educational purposes only.

---

<div align="center">
  <sub>Built with ❤️ for security researchers and ethical hackers</sub>
</div>

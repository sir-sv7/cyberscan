/**
 * Utility Functions
 */

/**
 * Validate and format target URL or IP
 */
export function formatTarget(input: string): string {
    const ipPattern = /^(\d{1,3}\.){3}\d{1,3}$/;
    let formatted = input.trim();

    if (ipPattern.test(formatted)) {
        return `http://${formatted}`;
    } else if (!formatted.startsWith('http://') && !formatted.startsWith('https://')) {
        return `https://${formatted}`;
    }

    return formatted;
}

/**
 * Validate IP address format
 */
export function isValidIP(ip: string): boolean {
    const parts = ip.split('.');
    if (parts.length !== 4) return false;

    return parts.every(part => {
        const num = parseInt(part, 10);
        return num >= 0 && num <= 255;
    });
}

/**
 * Validate domain format
 */
export function isValidDomain(domain: string): boolean {
    const domainPattern = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/i;
    return domainPattern.test(domain);
}

/**
 * Format timestamp
 */
export function formatTime(date: Date = new Date()): string {
    return date.toLocaleTimeString('en-US', {
        hour12: false,
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit'
    });
}

/**
 * Debounce function
 */
export function debounce<T extends (...args: any[]) => any>(
    func: T,
    wait: number
): (...args: Parameters<T>) => void {
    let timeout: ReturnType<typeof setTimeout>;

    return function executedFunction(...args: Parameters<T>) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };

        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

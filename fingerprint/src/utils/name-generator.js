/**
 * L0 Name Generator
 * Self-contained default English name tables; reads an external JSON file
 * only when an explicit `namesPath` is passed by the caller.
 */

import { randomInt } from 'node:crypto';
import fs from 'node:fs';
import logger from './logger.js';

export const DEFAULT_NAMES = Object.freeze({
    female: Object.freeze([
        'Alice', 'Amelia', 'Charlotte', 'Chloe', 'Claire', 'Eleanor',
        'Emma', 'Evelyn', 'Grace', 'Hannah', 'Harper', 'Isabella',
        'Lily', 'Mia', 'Natalie', 'Nora', 'Olivia', 'Rachel',
        'Sarah', 'Sophia', 'Stella', 'Victoria', 'Violet', 'Zoe'
    ]),
    male: Object.freeze([
        'Alexander', 'Andrew', 'Benjamin', 'Caleb', 'Charles', 'Christopher',
        'Daniel', 'David', 'Ethan', 'Gabriel', 'Henry', 'Isaac',
        'Jack', 'Jacob', 'James', 'Joseph', 'Liam', 'Lucas',
        'Matthew', 'Michael', 'Nathan', 'Noah', 'Oliver', 'Samuel'
    ])
});

export class NameGenerator {
    constructor({ namesPath = null } = {}) {
        this.names = {
            female: [...DEFAULT_NAMES.female],
            male: [...DEFAULT_NAMES.male]
        };
        if (namesPath) {
            this.loadNames(namesPath);
        }
    }

    /**
     * Load custom names from an explicitly provided JSON file path.
     * Falls back cleanly to built-in DEFAULT_NAMES when omitted or unreadable.
     */
    loadNames(namesPath = null) {
        if (!namesPath || typeof namesPath !== 'string') {
            this.names = {
                female: [...DEFAULT_NAMES.female],
                male: [...DEFAULT_NAMES.male]
            };
            return this.names;
        }
        try {
            if (!fs.existsSync(namesPath)) {
                logger.warn('Custom names file not found, using built-in default names', { namesPath });
                return this.names;
            }
            const parsed = JSON.parse(fs.readFileSync(namesPath, 'utf8'));
            const female = Array.isArray(parsed?.female) && parsed.female.length > 0
                ? parsed.female.map((x) => String(x).trim()).filter(Boolean)
                : [...DEFAULT_NAMES.female];
            const male = Array.isArray(parsed?.male) && parsed.male.length > 0
                ? parsed.male.map((x) => String(x).trim()).filter(Boolean)
                : [...DEFAULT_NAMES.male];
            this.names = { female, male };
            logger.info(`Loaded ${this.names.female.length} female and ${this.names.male.length} male names`);
        } catch (error) {
            logger.error('Error loading custom names, using built-in defaults', { error: error.message });
        }
        return this.names;
    }

    /**
     * Get random name
     */
    getRandomName(gender = null) {
        if (!gender) {
            gender = Math.random() < 0.5 ? 'female' : 'male';
        }

        const nameList = this.names[gender] || [];
        if (nameList.length === 0) {
            return gender === 'female' ? DEFAULT_NAMES.female[0] : DEFAULT_NAMES.male[0];
        }

        return nameList[Math.floor(Math.random() * nameList.length)];
    }

    /**
     * Generate random username
     */
    generateUsername(firstName, lastName = null) {
        const cleanFirst = String(firstName || 'user').toLowerCase().replace(/[^a-z0-9]/g, '');
        const cleanLast = lastName ? String(lastName).toLowerCase().replace(/[^a-z0-9]/g, '') : '';
        const randomNum = 10 + Math.floor(Math.random() * 9990);
        const year = 1990 + Math.floor(Math.random() * 30);

        if (cleanLast) {
            return `${cleanFirst}${cleanLast}${year}${randomNum}`;
        }

        return `${cleanFirst}${randomNum}${year}`;
    }

    /**
     * Generate strong password using cryptographic RNG
     */
    generatePassword(length = 16) {
        const groups = [
            'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
            'abcdefghijklmnopqrstuvwxyz',
            '0123456789',
            '!@#$%^&*'
        ];
        const chars = groups.join('');
        const arr = groups.map((group) => group[randomInt(group.length)]);

        for (let i = arr.length; i < length; i += 1) {
            arr.push(chars[randomInt(chars.length)]);
        }

        // Unbiased Fisher-Yates shuffle
        for (let i = arr.length - 1; i > 0; i -= 1) {
            const j = randomInt(i + 1);
            const tmp = arr[i];
            arr[i] = arr[j];
            arr[j] = tmp;
        }
        return arr.join('');
    }

    /**
     * Generate full account data
     */
    generateAccountData() {
        const gender = Math.random() < 0.5 ? 'female' : 'male';
        const firstName = this.getRandomName(gender);
        let lastName = this.getRandomName(gender);
        if (lastName === firstName) {
            lastName = this.getRandomName(gender);
        }
        const username = this.generateUsername(firstName, lastName);
        const password = this.generatePassword();
        const email = `${username}@gmail.com`;

        return {
            firstName,
            lastName,
            fullName: `${firstName} ${lastName}`,
            username,
            email,
            password,
            gender
        };
    }
}

export default new NameGenerator();

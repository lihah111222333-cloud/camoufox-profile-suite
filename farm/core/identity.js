/**
 * 身份生成器：姓名 / 生日 / 密码 / 邮箱 localpart
 * 支持 seed 复现（同一 seed -> 同一身份），便于排障与重放。
 */

export const NAME_POOLS = Object.freeze({
    US: {
        first: ['James', 'Michael', 'Daniel', 'Christopher', 'Anthony', 'Emily', 'Sarah', 'Jessica', 'Ashley', 'Michelle'],
        last: ['Smith', 'Johnson', 'Williams', 'Brown', 'Jones', 'Miller', 'Davis', 'Wilson', 'Anderson', 'Taylor']
    },
    GB: {
        first: ['Oliver', 'Harry', 'George', 'Jack', 'Charlie', 'Olivia', 'Amelia', 'Isla', 'Ava', 'Grace'],
        last: ['Smith', 'Jones', 'Taylor', 'Brown', 'Williams', 'Wilson', 'Evans', 'Thomas', 'Roberts', 'Walker']
    },
    CA: {
        first: ['Liam', 'Noah', 'Ethan', 'Lucas', 'Mason', 'Emma', 'Olivia', 'Sophia', 'Chloe', 'Abigail'],
        last: ['Martin', 'Roy', 'Tremblay', 'Gagnon', 'Leblanc', 'Cote', 'Bouchard', 'Gauthier', 'Morin', 'Lavoie']
    },
    AU: {
        first: ['Jack', 'William', 'Noah', 'Thomas', 'Henry', 'Charlotte', 'Olivia', 'Amelia', 'Mia', 'Grace'],
        last: ['Smith', 'Jones', 'Williams', 'Brown', 'Wilson', 'Taylor', 'Nguyen', 'Martin', 'White', 'Anderson']
    },
    DE: {
        first: ['Lukas', 'Maximilian', 'Felix', 'Jonas', 'Leon', 'Hannah', 'Emma', 'Mia', 'Sofia', 'Lena'],
        last: ['Muller', 'Schmidt', 'Schneider', 'Fischer', 'Weber', 'Meyer', 'Wagner', 'Becker', 'Hoffmann', 'Schulz']
    },
    FR: {
        first: ['Lucas', 'Hugo', 'Louis', 'Gabriel', 'Jules', 'Emma', 'Lea', 'Manon', 'Chloe', 'Camille'],
        last: ['Martin', 'Bernard', 'Dubois', 'Thomas', 'Robert', 'Richard', 'Petit', 'Durand', 'Leroy', 'Moreau']
    },
    JP: {
        first: ['Haruto', 'Yuto', 'Sota', 'Ren', 'Riku', 'Yui', 'Aoi', 'Hina', 'Sakura', 'Mei'],
        last: ['Sato', 'Suzuki', 'Takahashi', 'Tanaka', 'Watanabe', 'Ito', 'Yamamoto', 'Nakamura', 'Kobayashi', 'Kato']
    },
    SG: {
        first: ['Wei', 'Jun', 'Kai', 'Hao', 'Ming', 'Hui', 'Xin', 'Ling', 'Mei', 'Yan'],
        last: ['Tan', 'Lim', 'Lee', 'Ng', 'Ong', 'Goh', 'Chua', 'Wong', 'Teo', 'Koh']
    },
    TH: {
        first: ['Somchai', 'Somsak', 'Prasert', 'Anan', 'Niran', 'Nattaya', 'Siriporn', 'Pimchan', 'Kanya', 'Malee'],
        last: ['Saetang', 'Rattanakorn', 'Srisai', 'Chaiyaporn', 'Thongchai', 'Wongsawat', 'Phuwadon', 'Sukhum', 'Aram', 'Boonsri']
    },
    VN: {
        first: ['Minh', 'Hung', 'Tuan', 'Duc', 'Quang', 'Linh', 'Huong', 'Trang', 'Mai', 'Thao'],
        last: ['Nguyen', 'Tran', 'Le', 'Pham', 'Hoang', 'Vu', 'Dang', 'Bui', 'Do', 'Ho']
    },
    ID: {
        first: ['Budi', 'Agus', 'Dedi', 'Eko', 'Rizky', 'Siti', 'Dewi', 'Ayu', 'Rina', 'Indah'],
        last: ['Santoso', 'Wijaya', 'Setiawan', 'Kurniawan', 'Saputra', 'Halim', 'Gunawan', 'Pratama', 'Hidayat', 'Susanto']
    },
    PH: {
        first: ['Jose', 'Juan', 'Mark', 'Carlo', 'Angelo', 'Maria', 'Ana', 'Rosa', 'Liza', 'Grace'],
        last: ['Santos', 'Reyes', 'Cruz', 'Bautista', 'Garcia', 'Mendoza', 'Torres', 'Flores', 'Ramos', 'Aquino']
    },
    BR: {
        first: ['Joao', 'Pedro', 'Lucas', 'Gabriel', 'Rafael', 'Maria', 'Ana', 'Julia', 'Beatriz', 'Larissa'],
        last: ['Silva', 'Santos', 'Oliveira', 'Souza', 'Lima', 'Costa', 'Pereira', 'Ferreira', 'Almeida', 'Rodrigues']
    },
    NG: {
        first: ['Chinedu', 'Emeka', 'Tunde', 'Femi', 'Ibrahim', 'Ngozi', 'Adaeze', 'Funmi', 'Aisha', 'Chioma'],
        last: ['Okafor', 'Adeyemi', 'Balogun', 'Eze', 'Okonkwo', 'Adebayo', 'Ibrahim', 'Nwosu', 'Obi', 'Yusuf']
    }
});

export function mulberry32(seed) {
    let a = seed >>> 0;
    return function next() {
        a = (a + 0x6d2b79f5) >>> 0;
        let t = a;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

export function hashSeed(value) {
    let h = 2166136261;
    const s = String(value);
    for (let i = 0; i < s.length; i += 1) {
        h ^= s.charCodeAt(i);
        h = Math.imul(h, 16777619);
    }
    return h >>> 0;
}

const PASS_UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const PASS_LOWER = 'abcdefghijkmnopqrstuvwxyz';
const PASS_DIGIT = '23456789';
const PASS_SYMBOL = '!@#$%^&*-_';

/** 生成满足主流交易所策略的密码（长度 12-16，必含大小写与数字） */
export function generatePassword(rand, { allowSymbol = true, length } = {}) {
    const pick = (pool) => pool[Math.floor(rand() * pool.length)];
    const len = length ?? 12 + Math.floor(rand() * 5);
    const chars = [pick(PASS_UPPER), pick(PASS_LOWER), pick(PASS_DIGIT)];
    if (allowSymbol) chars.push(pick(PASS_SYMBOL));
    const pool = PASS_UPPER + PASS_LOWER + PASS_DIGIT + (allowSymbol ? PASS_SYMBOL : '');
    while (chars.length < len) chars.push(pick(pool));
    for (let i = chars.length - 1; i > 0; i -= 1) {
        const j = Math.floor(rand() * (i + 1));
        [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join('');
}

function pickFrom(rand, list) {
    return list[Math.floor(rand() * list.length)];
}

function birthDate(rand, { minAge = 24, maxAge = 45 } = {}) {
    const year = new Date().getUTCFullYear() - (minAge + Math.floor(rand() * (maxAge - minAge + 1)));
    const month = 1 + Math.floor(rand() * 12);
    const day = 1 + Math.floor(rand() * 27);
    return { year, month, day };
}

/**
 * @param {object} opts
 * @param {string} opts.country   ISO 国家码（决定姓名池）
 * @param {string} [opts.seed]    复现种子，默认随机
 * @param {boolean} [opts.allowSymbol=true]
 */
export function generateIdentity({ country = 'US', seed, allowSymbol = true, minAge = 24, maxAge = 45 } = {}) {
    const pool = NAME_POOLS[country] || NAME_POOLS.US;
    const rand = mulberry32(seed == null ? Math.floor(Math.random() * 4294967296) : hashSeed(seed));
    const firstName = pickFrom(rand, pool.first);
    const lastName = pickFrom(rand, pool.last);
    const dob = birthDate(rand, { minAge, maxAge });
    const password = generatePassword(rand, { allowSymbol });
    const suffix = 100 + Math.floor(rand() * 8900);
    const localpart = `${firstName}.${lastName}${suffix}`.toLowerCase().replace(/[^a-z0-9.]/g, '');
    return {
        firstName,
        lastName,
        fullName: `${firstName} ${lastName}`,
        localpart,
        password,
        dob,
        dobISO: `${dob.year}-${String(dob.month).padStart(2, '0')}-${String(dob.day).padStart(2, '0')}`,
        country
    };
}

export default { generateIdentity, generatePassword, NAME_POOLS, mulberry32, hashSeed };

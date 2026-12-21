import { useEffect } from 'react';
import { useAuth } from '@/hooks/use-auth';
import { ensureUserKeyPair } from '@/lib/e2ee';

/**
 * Siapkan kunci perangkat E2EE sejak pengguna (kandidat/wali) membuka aplikasi,
 * bukan baru saat membuka chat. Dengan begitu kunci publik sudah terdaftar
 * ketika kunci ruang dibuat, dan keempat anggota langsung dibungkuskan kunci.
 */
export function useE2eeBootstrap(): void {
    const { user } = useAuth();
    const userId = user?.id ?? null;
    const roleName = user?.role?.name ?? null;

    useEffect(() => {
        if (!userId || (roleName !== 'candidate' && roleName !== 'guardian')) {
            return;
        }

        void ensureUserKeyPair(userId);
    }, [userId, roleName]);
}

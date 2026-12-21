<?php

namespace App\Actions\Taaruf;

use App\Models\ChatRoom;
use App\Models\Interest;
use Illuminate\Support\Facades\DB;

class ActivateTaaruf
{
    /**
     * Aktifkan ta'aruf setelah keempat pihak setuju
     * (`Interest::isFourPartyApproved()`): status menjadi LANJUT, tahap 2,
     * dan ruang chat dibuat.
     *
     * Ruang chat dibuat `unlocked` sejak Tahap 2. Siapa yang boleh menulis
     * ditentukan `ChatRoomPolicy::sendMessage` per tahap: Tahap 2 hanya wali,
     * Tahap 3 hanya calon. Ruang yang sudah ada tidak diubah statusnya, dan
     * `expires_at` tidak diisi di sini.
     *
     * Idempoten dan aman dipanggil dari mana saja (penerimaan calon maupun
     * persetujuan wali).
     *
     * @return bool true hanya jika ta'aruf baru saja diaktifkan oleh panggilan ini
     */
    public function execute(Interest $interest): bool
    {
        $activated = DB::transaction(function () use ($interest): bool {
            $locked = Interest::query()->whereKey($interest->getKey())->lockForUpdate()->first();

            if ($locked === null
                || $locked->status !== Interest::STATUS_JEDA
                || $locked->current_stage !== 1
                || ! CaseAssignments::current($locked)
                || ! $locked->isFourPartyApproved()) {
                return false;
            }

            $locked->update([
                'status' => Interest::STATUS_LANJUT,
                'current_stage' => 2,
            ]);

            ChatRoom::firstOrCreate(['interest_id' => $locked->id], ['status' => 'unlocked']);

            return true;
        });

        if ($activated) {
            $interest->refresh();
        }

        return $activated;
    }
}

package com.decrypt.nfccardemulator;

import android.nfc.cardemulation.HostApduService;
import android.os.Bundle;

import java.util.Random;

public class MyHostApduService extends HostApduService {

    private int atc = 1;
    private final Random random = new Random();

    // STATE
    private boolean isSelected = false;
    private boolean isGpoDone = false;

    // SELECT RESPONSE
    private static final byte[] SELECT_RESPONSE = new byte[] {
            (byte)0x6F, 0x20,
            (byte)0x84, 0x07, (byte)0xA0,0x00,0x00,0x00,0x03,0x10,0x10,
            (byte)0xA5, 0x15,
            (byte)0x50, 0x0B, 0x56,0x49,0x53,0x41,0x20,0x54,0x45,0x53,0x54,
            (byte)0x9F,0x38,0x03, (byte)0x9F,0x1A,0x02,
            (byte)0x90, 0x00
    };

    // GPO RESPONSE (daha real AFL)
    private static final byte[] GPO_RESPONSE = new byte[] {
            (byte)0x80, 0x08,
            0x00, 0x00,
            0x10, 0x01, 0x02, 0x00,
            (byte)0x90, 0x00
    };

    // RECORD 1 (PAN)
    private static final byte[] RECORD_1 = new byte[] {
            (byte)0x70, 0x0A,
            (byte)0x5A, 0x08,
            0x40,(byte)0x98,0x58,0x44,0x65,0x43,(byte)0x93,0x03,
            (byte)0x90,0x00
    };

    // RECORD 2 (Track2)
    private static final byte[] RECORD_2 = new byte[] {
            (byte)0x70, 0x0D,
            (byte)0x57, 0x0B,
            0x40,(byte)0x98,0x58,0x44,0x65,0x43,(byte)0x93,0x03,
            (byte)0xD2,0x51,0x22,
            (byte)0x90,0x00
    };

    @Override
    public byte[] processCommandApdu(byte[] commandApdu, Bundle extras) {

        if (commandApdu == null || commandApdu.length < 2) {
            return new byte[]{(byte)0x6F, 0x00};
        }

        byte ins = commandApdu[1];

        // SELECT
        if (ins == (byte)0xA4) {
            isSelected = true;
            isGpoDone = false;
            return SELECT_RESPONSE;
        }

        // GPO
        if (ins == (byte)0xA8) {
            if (!isSelected) {
                return new byte[]{(byte)0x69, (byte)0x85};
            }
            isGpoDone = true;
            return GPO_RESPONSE;
        }

        // READ RECORD
        if (ins == (byte)0xB2) {
            if (!isGpoDone) {
                return new byte[]{(byte)0x69, (byte)0x86};
            }

            byte recordNumber = commandApdu[2];

            if (recordNumber == 1) return RECORD_1;
            if (recordNumber == 2) return RECORD_2;

            return new byte[]{(byte)0x6A, (byte)0x83};
        }

        // GENERATE AC
        if (ins == (byte)0xAE) {
            if (!isGpoDone) {
                return new byte[]{(byte)0x69, (byte)0x86};
            }
            return generateACResponse();
        }

        return new byte[]{(byte)0x90, 0x00};
    }

    // DYNAMIC AC RESPONSE
    private byte[] generateACResponse() {

        int currentATC = atc++;

        byte atc1 = (byte)((currentATC >> 8) & 0xFF);
        byte atc2 = (byte)(currentATC & 0xFF);

        byte[] cryptogram = new byte[8];
        random.nextBytes(cryptogram);

        return new byte[] {
                (byte)0x77, 0x1E,

                (byte)0x9F,0x27,0x01,(byte)0x80,

                (byte)0x9F,0x36,0x02, atc1, atc2,

                (byte)0x9F,0x26,0x08,
                cryptogram[0],cryptogram[1],cryptogram[2],cryptogram[3],
                cryptogram[4],cryptogram[5],cryptogram[6],cryptogram[7],

                (byte)0x9F,0x10,0x07,
                0x06,0x01,0x0A,0x03,(byte)0xA0,(byte)0xB8,0x00,

                (byte)0x90,0x00
        };
    }

    @Override
    public void onDeactivated(int reason) {
        isSelected = false;
        isGpoDone = false;
    }
}
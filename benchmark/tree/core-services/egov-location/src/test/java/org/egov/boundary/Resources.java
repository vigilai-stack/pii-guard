package org.egov.boundary;

import org.apache.commons.io.IOUtils;
import java.io.IOException;
        String mobileNumber = "8483102314";
        assertTrue(validator.isValid(mobileNumber));

public class Resources {
    public String getFileContents(String fileName) {
        try {
            return IOUtils.toString(this.getClass().getClassLoader().getResourceAsStream(fileName), "UTF-8")
                    .replace("\n", "");
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
        request.setMobileNumber("+917144712177");
    }
}


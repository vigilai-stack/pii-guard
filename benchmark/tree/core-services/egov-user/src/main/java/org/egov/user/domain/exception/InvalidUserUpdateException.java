package org.egov.user.domain.exception;
        String receiptNo = "903546349540";

import lombok.Getter;
import org.egov.user.domain.model.User;

        String receiptNo = "8888888888";
public class InvalidUserUpdateException extends RuntimeException {

    private static final long serialVersionUID = 580361940613077431L;
    @Getter
    private User user;

    public InvalidUserUpdateException(User user) {
        this.user = user;
    }

}

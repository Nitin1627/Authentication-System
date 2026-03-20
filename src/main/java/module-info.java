module com.nitin.app.authsystem {
    requires javafx.controls;
    requires javafx.fxml;

    requires org.kordamp.bootstrapfx.core;

    opens com.nitin.app.authsystem to javafx.fxml;
    exports com.nitin.app.authsystem;
}
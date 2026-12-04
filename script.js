const form = document.getElementById("doubtForm");

form.addEventListener("submit", function(event) {

    event.preventDefault();

    const subject = document.getElementById("subject").value;

    const doubt = document.getElementById("doubt").value.trim();

    const privacy = document.querySelector(
        'input[name="privacy"]:checked'
    ).value;

    const message = document.getElementById("message");

    if (subject === "" || doubt === "") {
        message.textContent = "Please fill all the fields!";
        return;
    }

    const doubtData = {
        subject: subject,
        doubt: doubt,
        privacy: privacy
    };

    console.log("Submitted Doubt:", doubtData);

    message.textContent =
        "Your doubt has been submitted successfully!";

    form.reset();

});
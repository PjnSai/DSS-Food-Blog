// Behaviour for the recipe form. Kept in a static file so the CSP can forbid inline scripts.
document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-action], [data-clear]");
  if (!el) return;
  if (el.dataset.clear) { document.getElementById(el.dataset.clear).value = ""; return; }
  switch (el.dataset.action) {
    case "add-ingredient": addIngredient(); break;
    case "add-step": addStep(); break;
    case "remove-item": removeItem(el); break;
    case "clear-tags": clearTags(); break;
  }
});

  function addIngredient() {
    const div = document.getElementById("ingredientsList");
    const container = document.createElement("div");
    container.className = "ingredient-item";
    const input = document.createElement("input");
    input.type = "text";
    input.name = "ingredients[]";
    input.placeholder = "e.g., 1 cup flour";
    input.required = true;
    const remove = document.createElement("button");
    remove.type = "button";
    remove.innerText = "Remove";
    remove.onclick = function () { removeItem(remove); };
    container.appendChild(input);
    container.appendChild(remove);
    div.appendChild(container);
  }

  function addStep() {
    const div = document.getElementById("stepsList");
    const container = document.createElement("div");
    container.className = "step-item";
    const input = document.createElement("input");
    input.type = "text";
    input.name = "steps[]";
    input.placeholder = "e.g., Mix flour and sugar";
    input.required = true;
    const remove = document.createElement("button");
    remove.type = "button";
    remove.innerText = "Remove";
    remove.onclick = function () { removeItem(remove); };
    container.appendChild(input);
    container.appendChild(remove);
    div.appendChild(container);
  }

  function removeItem(button) {
  const list = button.closest(".dynamic-list");
  const items = list.querySelectorAll("input[name$='[]']");
  
  if (items.length <= 1) {
    alert("You must have at least one item.");
    return;
  }

  const container = button.parentElement;
  container.remove();
}
function clearTags() {
  const tagSelect = document.getElementById("tags");
  for (let option of tagSelect.options) {
    option.selected = false;
  }
}

document.getElementById("recipeForm").addEventListener("submit", function (e) {
  const mainImage = document.getElementById("main_image").files[0];
  const extraImages = document.getElementById("extra_images").files;

  const isValidFile = (file) => {
    return file && ['image/jpeg', 'image/png', 'image/gif', 'image/webp'].includes(file.type);
  };

  if (mainImage && !isValidFile(mainImage)) {
    alert("Main image must be a JPG, PNG, GIF, or WebP.");
    e.preventDefault();
    return;
  }

  for (let file of extraImages) {
    if (!isValidFile(file)) {
      alert("Extra images must be JPG, PNG, GIF, or WebP only.");
      e.preventDefault();
      return;
    }
  }

  // Same limits as the server, checked here only to save a wasted upload.
  const maxBytes = Number(this.dataset.maxBytes);
  const maxExtra = Number(this.dataset.maxExtra);
  if (extraImages.length > maxExtra) {
    alert(`You can add up to ${maxExtra} extra images.`);
    e.preventDefault();
    return;
  }
  for (const file of [mainImage, ...extraImages]) {
    if (file && file.size > maxBytes) {
      alert(`Each image must be ${maxBytes / 1024 / 1024} MB or smaller.`);
      e.preventDefault();
      return;
    }
  }
});

function setupDropZone(inputElement) {
  const form = document.getElementById("recipeForm");

  form.addEventListener("dragover", (e) => {
    e.preventDefault();
  });

  form.addEventListener("drop", (e) => {
    e.preventDefault();
    const files = [...e.dataTransfer.files];

    const isValidImage = (file) =>
      ['image/jpeg', 'image/png', 'image/gif', 'image/webp'].includes(file.type);

    if (files.some(file => !isValidImage(file))) {
      alert("Only image files (JPG, PNG, GIF, WebP) can be uploaded.");
      return;
    }

    const dt = new DataTransfer();
    files.forEach(file => {
      if (isValidImage(file)) dt.items.add(file);
    });

    // Assign files to the right input
    if (inputElement.multiple) {
      inputElement.files = dt.files;
    } else {
      const dtSingle = new DataTransfer();
      if (dt.files[0]) dtSingle.items.add(dt.files[0]);
      inputElement.files = dtSingle.files;
    }
  });
}

setupDropZone(document.getElementById("main_image"));
setupDropZone(document.getElementById("extra_images"));
